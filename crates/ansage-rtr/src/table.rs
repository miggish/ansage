//! Route origin validation (RFC 6811) against a set of VRPs.
//!
//! A [`VrpTable`] never changes. [`VrpTable::apply`] builds a new one, so an
//! update that does not fit leaves the data in use untouched, and a preview
//! can keep a table while the daemon moves on.

use std::iter;

use ansage_bgp::wire::{Prefix, Prefix4, Prefix6};

use crate::{
    session::{Change, Update},
    wire::Vrp,
};

/// Result of origin validation (RFC 6811 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Validity {
    /// No VRP covers the prefix.
    NotFound,
    /// A covering VRP allows this origin AS and prefix length.
    Valid,
    /// VRPs cover the prefix, but none allows the route.
    Invalid,
}

/// A prefix type of one family.
trait Net: Copy + Ord {
    fn covers(self, other: Self) -> bool;
    fn wrap(self) -> Prefix;
}

macro_rules! net {
    ($name:ident, $variant:ident) => {
        impl Net for $name {
            fn covers(self, other: Self) -> bool {
                self.prefix_len() <= other.prefix_len()
                    && Self::new(other.addr(), self.prefix_len()) == Ok(self)
            }

            fn wrap(self) -> Prefix {
                Prefix::$variant(self)
            }
        }
    };
}

net!(Prefix4, V4);
net!(Prefix6, V6);

/// One VRP: 16 bytes for IPv4, 28 for IPv6.
#[derive(Debug, Clone, Copy)]
struct Node<P> {
    prefix: P,
    max_len: u8,
    asn: u32,
    /// The nearest earlier node whose prefix covers this one or is the same.
    parent: u32,
}

const _: () = assert!(size_of::<Node<Prefix4>>() == 16 && size_of::<Node<Prefix6>>() == 28);

const NO_PARENT: u32 = u32::MAX;

/// Sorted by address, then prefix length. A covering prefix therefore comes
/// before everything it covers, and following `parent` from any node visits
/// all nodes that cover it.
#[derive(Debug, Clone)]
struct Nodes<P>(Box<[Node<P>]>);

impl<P> Default for Nodes<P> {
    fn default() -> Self {
        Self(Box::default())
    }
}

impl<P: Net> Nodes<P> {
    /// `sorted` as (prefix, maximum length, AS).
    fn new(sorted: impl Iterator<Item = (P, u8, u32)>) -> Self {
        let mut nodes: Vec<Node<P>> = Vec::with_capacity(sorted.size_hint().0);
        for (prefix, max_len, asn) in sorted {
            let mut parent = u32::try_from(nodes.len()).map_or(NO_PARENT, |n| n.wrapping_sub(1));
            while let Some(node) = nodes.get(parent as usize) {
                if node.prefix.covers(prefix) {
                    break;
                }
                parent = node.parent;
            }
            nodes.push(Node {
                prefix,
                max_len,
                asn,
                parent,
            });
        }
        Self(nodes.into())
    }

    /// Nodes whose prefix covers `prefix` or is the same, longest first.
    fn covering(&self, prefix: P) -> impl Iterator<Item = &Node<P>> {
        // A node that covers `prefix` sorts before it, and covers all nodes
        // in between. So it is an ancestor of the last one, or that one.
        let end = self.0.partition_point(|n| n.prefix <= prefix);
        let get = |i: u32| self.0.get(i as usize);
        let last = end.checked_sub(1).and_then(|i| self.0.get(i));
        iter::successors(last, move |n| get(n.parent)).skip_while(move |n| !n.prefix.covers(prefix))
    }

    fn validate(&self, prefix: P, len: u8, origin: Option<u32>) -> Validity {
        let mut result = Validity::NotFound;
        for node in self.covering(prefix) {
            // AS 0 allows nobody (RFC 7607), not even a route from AS 0.
            if len <= node.max_len && node.asn != 0 && origin == Some(node.asn) {
                return Validity::Valid;
            }
            result = Validity::Invalid;
        }
        result
    }

    fn iter(&self) -> impl Iterator<Item = Vrp> {
        self.0.iter().map(Node::vrp)
    }
}

impl<P: Net> Node<P> {
    fn vrp(&self) -> Vrp {
        Vrp {
            prefix: self.prefix.wrap(),
            max_len: self.max_len,
            asn: self.asn,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VrpTable {
    v4: Nodes<Prefix4>,
    v6: Nodes<Prefix6>,
}

impl VrpTable {
    /// `sorted` in the order of `Vrp`: IPv4 before IPv6.
    fn new(sorted: &[Vrp]) -> Self {
        let split = sorted.partition_point(|v| matches!(v.prefix, Prefix::V4(_)));
        let (v4, v6) = sorted.split_at(split);
        Self {
            v4: Nodes::new(v4.iter().filter_map(|v| match v.prefix {
                Prefix::V4(p) => Some((p, v.max_len, v.asn)),
                Prefix::V6(_) => None,
            })),
            v6: Nodes::new(v6.iter().filter_map(|v| match v.prefix {
                Prefix::V6(p) => Some((p, v.max_len, v.asn)),
                Prefix::V4(_) => None,
            })),
        }
    }

    /// Validates a route. `origin` is the last AS of the path, or `None` if
    /// there is no single one, as with an AS_SET. Such a route is never valid
    /// (RFC 6811 §2).
    pub fn validate(&self, prefix: &Prefix, origin: Option<u32>) -> Validity {
        match *prefix {
            Prefix::V4(p) => self.v4.validate(p, p.prefix_len(), origin),
            Prefix::V6(p) => self.v6.validate(p, p.prefix_len(), origin),
        }
    }

    /// The VRPs that decide about `prefix`, most specific first.
    pub fn covering(&self, prefix: &Prefix) -> Vec<Vrp> {
        match *prefix {
            Prefix::V4(p) => self.v4.covering(p).map(Node::vrp).collect(),
            Prefix::V6(p) => self.v6.covering(p).map(Node::vrp).collect(),
        }
    }

    /// Whether any VRP covers `prefix`.
    fn covers(&self, prefix: &Prefix) -> bool {
        match *prefix {
            Prefix::V4(p) => self.v4.covering(p).next().is_some(),
            Prefix::V6(p) => self.v6.covering(p).next().is_some(),
        }
    }

    /// All VRPs, sorted.
    pub fn iter(&self) -> impl Iterator<Item = Vrp> {
        self.v4.iter().chain(self.v6.iter())
    }

    /// Number of IPv4 and IPv6 VRPs.
    pub fn len(&self) -> [usize; 2] {
        [self.v4.0.len(), self.v6.0.len()]
    }

    pub fn is_empty(&self) -> bool {
        self.len() == [0, 0]
    }

    /// The table after `update`, and what it changes. If a change does not
    /// fit, returns it for
    /// [`Session::reject`](crate::session::Session::reject).
    pub fn apply(&self, update: Update) -> Result<(Self, Affected), Change> {
        let (new, changed) = match update {
            Update::Full(mut vrps) => {
                vrps.sort_unstable();
                if let Some(pair) = vrps.windows(2).find(|w| w[0] == w[1]) {
                    return Err(Change {
                        announce: true,
                        vrp: pair[0],
                    });
                }
                let mut changed = Vec::new();
                merge(self.iter(), vrps.iter().copied(), |vrp, old, new| {
                    if old != new {
                        changed.push(vrp);
                    }
                });
                (vrps, changed)
            }
            Update::Changes(mut changes) => {
                // Stable, so the changes of one VRP stay in order.
                changes.sort_by_key(|c| c.vrp);
                let groups = changes.chunk_by(|a, b| a.vrp == b.vrp);
                // Each change must flip what the previous one left.
                for group in groups.clone() {
                    if let Some(pair) = group.windows(2).find(|w| w[0].announce == w[1].announce) {
                        return Err(pair[1]);
                    }
                }
                let mut vrps = Vec::new();
                let mut changed = Vec::new();
                let mut misfit = None;
                let mut groups = groups.peekable();
                for vrp in self.iter() {
                    while let Some(group) = groups.next_if(|g| g[0].vrp < vrp) {
                        misfit = misfit.or(add(group, &mut vrps, &mut changed));
                    }
                    match groups.next_if(|g| g[0].vrp == vrp) {
                        None => vrps.push(vrp),
                        Some(group) if group[0].announce => misfit = misfit.or(Some(group[0])),
                        Some(group) if group[group.len() - 1].announce => vrps.push(vrp),
                        Some(_) => changed.push(vrp),
                    }
                }
                for group in groups {
                    misfit = misfit.or(add(group, &mut vrps, &mut changed));
                }
                if let Some(change) = misfit {
                    return Err(change);
                }
                (vrps, changed)
            }
        };
        Ok((Self::new(&new), Affected(Self::new(&changed))))
    }
}

/// Applies the changes of a VRP that is not in the table. Returns the first
/// one if it is a withdrawal.
fn add(group: &[Change], vrps: &mut Vec<Vrp>, changed: &mut Vec<Vrp>) -> Option<Change> {
    if !group[0].announce {
        return Some(group[0]);
    }
    if group[group.len() - 1].announce {
        vrps.push(group[0].vrp);
        changed.push(group[0].vrp);
    }
    None
}

/// Walks two sorted lists and reports for each VRP which of them has it.
fn merge(
    old: impl Iterator<Item = Vrp>,
    new: impl Iterator<Item = Vrp>,
    mut report: impl FnMut(Vrp, bool, bool),
) {
    let (mut old, mut new) = (old.peekable(), new.peekable());
    while let Some(vrp) = [old.peek(), new.peek()]
        .into_iter()
        .flatten()
        .min()
        .copied()
    {
        let in_old = old.next_if_eq(&vrp).is_some();
        let in_new = new.next_if_eq(&vrp).is_some();
        report(vrp, in_old, in_new);
    }
}

/// The VRPs added or removed by an update.
#[derive(Debug, Clone, Default)]
pub struct Affected(VrpTable);

impl Affected {
    /// Whether the validity of a route for `prefix` can have changed.
    pub fn contains(&self, prefix: &Prefix) -> bool {
        self.0.covers(prefix)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of VRPs added or removed.
    pub fn len(&self) -> usize {
        self.0.len().iter().sum()
    }
}
