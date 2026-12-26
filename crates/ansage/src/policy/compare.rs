//! What another import policy would do, judged by the routes the current one
//! let through. The tables hold a route as the import filter left it, and
//! nothing about rejected ones, so some answers are "unknown".

use ansage_bgp::wire::{PathAttr, Prefix};

use super::{Import, RouteView, Source, apply, attributes_match, prefix_matches, source_matches};
use crate::config::{Action, Rule};

/// What a policy may do with a route of which only the prefix (None: any)
/// and the source are known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Possible {
    pub accept: bool,
    pub reject: bool,
}

pub fn possible(rules: &[Rule], prefix: Option<&Prefix>, source: Source) -> Possible {
    let mut possible = Possible {
        accept: false,
        reject: false,
    };
    for rule in rules {
        if !source_matches(rule, source) || prefix.is_some_and(|p| !prefix_matches(rule, p)) {
            continue;
        }
        match rule.action {
            Action::Accept => possible.accept = true,
            Action::Reject => possible.reject = true,
        }
        // Later rules only count if this one may not match.
        if reads(rule) == 0 && (prefix.is_some() || rule.prefixes.is_empty()) {
            return possible;
        }
    }
    possible.reject = true;
    possible
}

/// A route that one of the accepting rules `from` lets in from `source`
/// could match an accepting rule of `export`, as far as their prefixes tell.
pub fn overlap(from: &[Rule], source: Source, export: &[Rule]) -> bool {
    export
        .iter()
        .filter(|r| r.action == Action::Accept && source_matches(r, source))
        .any(|to| {
            from.iter().any(|from| {
                from.prefixes.is_empty()
                    || to.prefixes.is_empty()
                    || from
                        .prefixes
                        .iter()
                        .any(|a| to.prefixes.iter().any(|b| a.overlaps(b)))
            })
        })
}

/// Groups of attributes that filter rules both test and change.
const PATH: u8 = 1;
const COMMUNITIES: u8 = 2;
const LARGE_COMMUNITIES: u8 = 4;

fn groups(path: bool, communities: bool, large_communities: bool) -> u8 {
    [
        (path, PATH),
        (communities, COMMUNITIES),
        (large_communities, LARGE_COMMUNITIES),
    ]
    .iter()
    .filter(|(included, _)| *included)
    .fold(0, |all, (_, group)| all | group)
}

/// What the conditions of `rule` test besides prefix and source.
fn reads(rule: &Rule) -> u8 {
    let path = rule.rpki.is_some()
        || !rule.origin_as.is_empty()
        || !rule.as_path_contains.is_empty()
        || rule.as_path_max_len.is_some();
    groups(
        path,
        !rule.communities.is_empty(),
        !rule.large_communities.is_empty(),
    )
}

/// What `rule` changes that a condition could test.
fn writes(rule: &Rule) -> u8 {
    let communities = !rule.add_communities.is_empty() || !rule.remove_communities.is_empty();
    let large = !rule.add_large_communities.is_empty() || !rule.remove_large_communities.is_empty();
    groups(rule.prepend > 0, communities, large)
}

fn subset<T: PartialEq>(small: &[T], large: &[T]) -> bool {
    small.iter().all(|x| large.contains(x))
}

/// Every route `narrow` matches is matched by `wide` too.
fn covers(wide: &Rule, narrow: &Rule) -> bool {
    // An empty list matches everything.
    fn list<T: PartialEq>(wide: &[T], narrow: &[T]) -> bool {
        wide.is_empty() || (!narrow.is_empty() && subset(narrow, wide))
    }
    (wide.source.is_none() || wide.source == narrow.source)
        && list(&wide.from_role, &narrow.from_role)
        && list(&wide.from_neighbor, &narrow.from_neighbor)
        && list(&wide.prefixes, &narrow.prefixes)
        && (wide.rpki.is_none() || wide.rpki == narrow.rpki)
        && list(&wide.origin_as, &narrow.origin_as)
        && list(&wide.as_path_contains, &narrow.as_path_contains)
        && wide
            .as_path_max_len
            .is_none_or(|max| narrow.as_path_max_len.is_some_and(|n| n <= max))
        && list(&wide.communities, &narrow.communities)
        && list(&wide.large_communities, &narrow.large_communities)
}

fn same_changes(a: &Rule, b: &Rule) -> bool {
    a.prepend == b.prepend
        && a.add_communities == b.add_communities
        && a.remove_communities == b.remove_communities
        && a.add_large_communities == b.add_large_communities
        && a.remove_large_communities == b.remove_large_communities
        && a.med == b.med
        && a.local_pref == b.local_pref
}

/// The rules by which `new` may accept routes from `source` that `old`
/// rejects, with at most one prefix range each. Empty only if it certainly
/// accepts none.
pub fn widened(old: &Import, new: &Import, source: Source) -> Vec<Rule> {
    let rules = match (old, new) {
        (_, Import::None) | (Import::All, _) => return Vec::new(),
        (_, Import::All) => std::slice::from_ref(&UNCHANGED),
        (_, Import::Filter(new)) => &new.rules,
    };
    let old = rules_of(old);
    let mut widened = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        if rule.action == Action::Reject || !source_matches(rule, source) {
            continue;
        }
        let ranges: Vec<_> = if rule.prefixes.is_empty() {
            vec![Vec::new()]
        } else {
            rule.prefixes.iter().map(|range| vec![*range]).collect()
        };
        for prefixes in ranges {
            let part = Rule {
                prefixes,
                ..rule.clone()
            };
            if !accepted_before(old, &rules[..i], &part) {
                widened.push(part);
            }
        }
    }
    widened
}

/// `old` accepts every route that matches `rule` and none of the rejecting
/// rules in `before`: an accepting rule matches all of them, and the
/// rejecting rules in front of it are still in `before`.
fn accepted_before(old: &[Rule], before: &[Rule], rule: &Rule) -> bool {
    for candidate in old {
        match candidate.action {
            Action::Accept if covers(candidate, rule) => return true,
            Action::Accept => {}
            Action::Reject => {
                let kept = before
                    .iter()
                    .any(|r| r.action == Action::Reject && covers(r, candidate));
                if !kept {
                    return false;
                }
            }
        }
    }
    false
}

/// The rule `import = "all"` stands for.
static UNCHANGED: Rule = Rule {
    source: None,
    from_role: Vec::new(),
    from_neighbor: Vec::new(),
    prefixes: Vec::new(),
    origin_as: Vec::new(),
    rpki: None,
    as_path_contains: Vec::new(),
    as_path_max_len: None,
    communities: Vec::new(),
    large_communities: Vec::new(),
    action: Action::Accept,
    prepend: 0,
    add_communities: Vec::new(),
    remove_communities: Vec::new(),
    add_large_communities: Vec::new(),
    remove_large_communities: Vec::new(),
    med: None,
    local_pref: None,
};

/// A stored route under another import policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refiltered {
    Same,
    Changed(Vec<PathAttr>),
    Rejected,
    Unknown,
}

fn rules_of(import: &Import) -> &[Rule] {
    match import {
        Import::Filter(filter) => &filter.rules,
        Import::None | Import::All => &[],
    }
}

/// What `new` does with a route that `old` accepted and stored as `route`.
/// `source` is where the route comes from with the new config.
pub fn refilter(old: &Import, new: &Import, route: &RouteView, source: Source) -> Refiltered {
    let after = RouteView { source, ..*route };
    match new {
        Import::None => return Refiltered::Rejected,
        Import::Filter(f) if !possible(&f.rules, Some(&route.prefix), source).accept => {
            return Refiltered::Rejected;
        }
        _ => {}
    }
    // The conditions see the stored route. That is right only if they test
    // nothing the old filter may have changed.
    let relevant =
        |rule: &&Rule, source| source_matches(rule, source) && prefix_matches(rule, &route.prefix);
    let written = rules_of(old)
        .iter()
        .filter(|r| r.action == Action::Accept && relevant(r, route.source))
        .fold(0, |all, r| all | writes(r));
    let read = rules_of(old)
        .iter()
        .filter(|r| relevant(r, route.source))
        .chain(rules_of(new).iter().filter(|r| relevant(r, source)))
        .fold(0, |all, r| all | reads(r));
    if written & read != 0 {
        return Refiltered::Unknown;
    }
    let first = |rules: &'_ [Rule], view: &RouteView| {
        rules.iter().position(|r| {
            source_matches(r, view.source)
                && prefix_matches(r, &view.prefix)
                && attributes_match(r, view)
        })
    };
    let old_rule = match old {
        Import::Filter(f) => match first(&f.rules, route).map(|i| &f.rules[i]) {
            Some(rule) if rule.action == Action::Accept => rule,
            // Not what this filter would have stored.
            _ => return Refiltered::Unknown,
        },
        Import::None | Import::All => &UNCHANGED,
    };
    let new_rule = match new {
        Import::Filter(f) => match first(&f.rules, &after).map(|i| &f.rules[i]) {
            Some(rule) if rule.action == Action::Accept => rule,
            _ => return Refiltered::Rejected,
        },
        Import::None | Import::All => &UNCHANGED,
    };
    if same_changes(old_rule, new_rule) {
        return Refiltered::Same;
    }
    // Undo what the old rule did, unless the new one does it again anyway.
    let lost = old_rule.prepend > 0
        || (old_rule.med.is_some() && new_rule.med.is_none())
        || !subset(&old_rule.add_communities, &new_rule.add_communities)
        || !subset(&old_rule.remove_communities, &new_rule.remove_communities)
        || !subset(
            &old_rule.add_large_communities,
            &new_rule.add_large_communities,
        )
        || !subset(
            &old_rule.remove_large_communities,
            &new_rule.remove_large_communities,
        );
    let mut attrs = route.attrs.to_vec();
    if old_rule.local_pref.is_some() && new_rule.local_pref.is_none() {
        // An eBGP neighbor's LOCAL_PREF is dropped on receipt.
        if !matches!(source, Source::Learned { ibgp: false, .. }) {
            return Refiltered::Unknown;
        }
        attrs.retain(|a| !matches!(a, PathAttr::LocalPref(_)));
    }
    if lost {
        return Refiltered::Unknown;
    }
    apply(new_rule, &mut attrs, route.local_asn);
    if attrs == route.attrs {
        Refiltered::Same
    } else {
        Refiltered::Changed(attrs)
    }
}
