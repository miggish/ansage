//! Route origin validation (RFC 6811) against a set of VRPs.
//!
//! A [`VrpTable`] never changes. [`VrpTable::apply`] builds a new one, so an
//! update that does not fit leaves the data in use untouched, and a preview
//! can keep a table while the daemon moves on.

use std::iter;

use ansage_bgp::wire::{Prefix, Prefix4, Prefix6};
use thiserror::Error;

use crate::{
    session::{Change, Update},
    wire::Vrp,
};

/// Most VRPs in a table, so that a broken cache cannot fill the memory.
/// Several times the number of all VRPs in 2026.
pub const MAX_VRPS: usize = 4_000_000;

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

/// A prefix with VRPs: 16 bytes for IPv4, 28 for IPv6.
#[derive(Debug, Clone, Copy)]
struct Node<P> {
    prefix: P,
    /// The nearest node whose prefix covers this one.
    parent: u32,
    /// Index of its first entry in [`Nodes::entries`]; they end where those
    /// of the next node start.
    first: u32,
}

/// What a VRP allows for its prefix.
#[derive(Debug, Clone, Copy)]
struct Entry {
    asn: u32,
    max_len: u8,
}

const _: () = assert!(size_of::<Node<Prefix4>>() == 16 && size_of::<Node<Prefix6>>() == 28);

const NO_PARENT: u32 = u32::MAX;

/// Sorted by address, then prefix length. A covering prefix therefore comes
/// before everything it covers, and following `parent` from any node visits
/// all nodes that cover it. Each step makes the prefix shorter, so this takes
/// at most as many steps as an address has bits, whatever the cache sends.
#[derive(Debug, Clone)]
struct Nodes<P> {
    nodes: Box<[Node<P>]>,
    /// By node, then AS, then maximum length.
    entries: Box<[Entry]>,
}

impl<P> Default for Nodes<P> {
    fn default() -> Self {
        Self {
            nodes: Box::default(),
            entries: Box::default(),
        }
    }
}

/// [`MAX_VRPS`] keeps every index far below this limit.
fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(NO_PARENT)
}

impl<P: Net> Nodes<P> {
    /// `sorted` by prefix, AS and maximum length.
    fn new(sorted: impl Iterator<Item = (P, Entry)> + Clone) -> Self {
        // Exact sizes: growing step by step would copy megabytes.
        let (mut prefixes, mut count, mut last) = (0, 0, None);
        for (prefix, _) in sorted.clone() {
            prefixes += usize::from(last.replace(prefix) != Some(prefix));
            count += 1;
        }
        let mut nodes: Vec<Node<P>> = Vec::with_capacity(prefixes);
        let mut entries = Vec::with_capacity(count);
        for (prefix, entry) in sorted {
            if nodes.last().is_none_or(|n| n.prefix != prefix) {
                let mut parent = nodes.len().checked_sub(1).map_or(NO_PARENT, index);
                while let Some(node) = nodes.get(parent as usize) {
                    if node.prefix.covers(prefix) {
                        break;
                    }
                    parent = node.parent;
                }
                nodes.push(Node {
                    prefix,
                    parent,
                    first: index(entries.len()),
                });
            }
            entries.push(entry);
        }
        Self {
            nodes: nodes.into(),
            entries: entries.into(),
        }
    }

    /// Nodes whose prefix covers `prefix` or is the same, longest first, with
    /// their entries.
    fn covering(&self, prefix: P) -> impl Iterator<Item = (P, &[Entry])> {
        // A node that covers `prefix` sorts before it, and covers all nodes
        // in between. So it is an ancestor of the last one, or that one.
        let end = self.nodes.partition_point(|n| n.prefix <= prefix);
        iter::successors(end.checked_sub(1), |&i| {
            Some(self.nodes[i].parent as usize).filter(|&i| i < self.nodes.len())
        })
        .skip_while(move |&i| !self.nodes[i].prefix.covers(prefix))
        .map(|i| (self.nodes[i].prefix, self.entries(i)))
    }

    fn entries(&self, node: usize) -> &[Entry] {
        let start = |i: usize| {
            self.nodes
                .get(i)
                .map_or(self.entries.len(), |n| n.first as usize)
        };
        &self.entries[start(node)..start(node + 1)]
    }

    fn validate(&self, prefix: P, len: u8, origin: Option<u32>) -> Validity {
        let mut result = Validity::NotFound;
        for (_, entries) in self.covering(prefix) {
            result = Validity::Invalid;
            // AS 0 allows nobody (RFC 7607), not even a route from AS 0.
            let Some(origin) = origin.filter(|&asn| asn != 0) else {
                break;
            };
            // The last entry of an AS has its greatest maximum length.
            let end = entries.partition_point(|e| e.asn <= origin);
            if entries[..end]
                .last()
                .is_some_and(|e| e.asn == origin && len <= e.max_len)
            {
                return Validity::Valid;
            }
        }
        result
    }

    fn sample(&self, prefix: P, limit: usize) -> (usize, Vec<Vrp>) {
        let mut sample = Vec::new();
        let mut count = 0;
        for (p, entries) in self.covering(prefix) {
            count += entries.len();
            sample.extend(entries.iter().take(limit - sample.len()).map(|e| e.vrp(p)));
        }
        (count, sample)
    }

    fn covering_vrps(&self, prefix: P) -> Vec<Vrp> {
        self.covering(prefix)
            .flat_map(|(p, entries)| entries.iter().map(move |e| e.vrp(p)))
            .collect()
    }

    fn iter(&self) -> impl Iterator<Item = Vrp> {
        self.nodes
            .iter()
            .enumerate()
            .flat_map(|(i, n)| self.entries(i).iter().map(|e| e.vrp(n.prefix)))
    }
}

impl Entry {
    fn vrp(self, prefix: impl Net) -> Vrp {
        Vrp {
            prefix: prefix.wrap(),
            asn: self.asn,
            max_len: self.max_len,
        }
    }
}

/// Why an update could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ApplyError {
    /// Announces a record that is already there, or withdraws one that is
    /// not.
    #[error("{} {}, maximum length {}, AS{}",
        if .0.announce { "duplicate" } else { "withdrawal of unknown" },
        .0.vrp.prefix, .0.vrp.max_len, .0.vrp.asn)]
    Misfit(Change),
    /// The table would exceed [`MAX_VRPS`].
    #[error("more than {MAX_VRPS} records")]
    TooMany,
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
        let entry = |v: &Vrp| Entry {
            asn: v.asn,
            max_len: v.max_len,
        };
        Self {
            v4: Nodes::new(v4.iter().filter_map(|v| match v.prefix {
                Prefix::V4(p) => Some((p, entry(v))),
                Prefix::V6(_) => None,
            })),
            v6: Nodes::new(v6.iter().filter_map(|v| match v.prefix {
                Prefix::V6(p) => Some((p, entry(v))),
                Prefix::V4(_) => None,
            })),
        }
    }

    /// Validates a route. `origin` is the last AS of the path (RFC 6811 §2):
    ///
    /// - With an empty path, as on our own and many iBGP routes, it is our own
    ///   AS.
    /// - `None` if the path ends in an AS_SET. Such a route is never valid.
    pub fn validate(&self, prefix: &Prefix, origin: Option<u32>) -> Validity {
        match *prefix {
            Prefix::V4(p) => self.v4.validate(p, p.prefix_len(), origin),
            Prefix::V6(p) => self.v6.validate(p, p.prefix_len(), origin),
        }
    }

    /// Count all covering records but materialize only the most specific few.
    pub fn covering_sample(&self, prefix: &Prefix, limit: usize) -> (usize, Vec<Vrp>) {
        match *prefix {
            Prefix::V4(p) => self.v4.sample(p, limit),
            Prefix::V6(p) => self.v6.sample(p, limit),
        }
    }

    /// The VRPs that decide about `prefix`, most specific first.
    pub fn covering(&self, prefix: &Prefix) -> Vec<Vrp> {
        match *prefix {
            Prefix::V4(p) => self.v4.covering_vrps(p),
            Prefix::V6(p) => self.v6.covering_vrps(p),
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
        [self.v4.entries.len(), self.v6.entries.len()]
    }

    pub fn is_empty(&self) -> bool {
        self.len() == [0, 0]
    }

    /// The table after `update`, and what it changes. Pass an error on to
    /// [`Session::reject`](crate::session::Session::reject).
    pub fn apply(&self, update: Update) -> Result<(Self, Affected), ApplyError> {
        self.apply_within(update, MAX_VRPS)
    }

    pub(crate) fn apply_within(
        &self,
        update: Update,
        max: usize,
    ) -> Result<(Self, Affected), ApplyError> {
        let (new, changed) = match update {
            Update::Full(vrps) => self.replace(vrps)?,
            Update::Changes(changes) => self.change(changes)?,
        };
        if new.len() > max {
            return Err(ApplyError::TooMany);
        }
        Ok((Self::new(&new), Affected(Self::new(&changed))))
    }

    /// Compare complete snapshots, including when a consumer skipped updates.
    pub fn affected_by(&self, next: &Self) -> Affected {
        let mut changed = Vec::new();
        merge(self.iter(), next.iter(), |vrp, old, new| {
            if old != new {
                changed.push(vrp);
            }
        });
        Affected(Self::new(&changed))
    }

    /// All VRPs after a full update, and those that differ.
    fn replace(&self, mut vrps: Vec<Vrp>) -> Result<(Vec<Vrp>, Vec<Vrp>), ApplyError> {
        vrps.sort_unstable();
        if let Some(pair) = vrps.windows(2).find(|w| w[0] == w[1]) {
            return Err(ApplyError::Misfit(Change {
                announce: true,
                vrp: pair[0],
            }));
        }
        let mut changed = Vec::new();
        merge(self.iter(), vrps.iter().copied(), |vrp, old, new| {
            if old != new {
                changed.push(vrp);
            }
        });
        Ok((vrps, changed))
    }

    /// All VRPs after `changes`, and those that differ.
    fn change(&self, mut changes: Vec<Change>) -> Result<(Vec<Vrp>, Vec<Vrp>), ApplyError> {
        // Stable, so the changes of one VRP stay in order.
        changes.sort_by_key(|c| c.vrp);
        let mut groups = changes.chunk_by(|a, b| a.vrp == b.vrp).peekable();
        let mut vrps = Vec::with_capacity(self.len().iter().sum());
        let mut changed = Vec::new();
        for vrp in self.iter() {
            while let Some(group) = groups.next_if(|g| g[0].vrp < vrp) {
                if present_after(group, false)? {
                    vrps.push(group[0].vrp);
                    changed.push(group[0].vrp);
                }
            }
            match groups.next_if(|g| g[0].vrp == vrp) {
                Some(group) if !present_after(group, true)? => changed.push(vrp),
                _ => vrps.push(vrp),
            }
        }
        for group in groups {
            if present_after(group, false)? {
                vrps.push(group[0].vrp);
                changed.push(group[0].vrp);
            }
        }
        Ok((vrps, changed))
    }
}

/// Whether a VRP is there after `changes` to it. The first change that does
/// not fit is an error.
fn present_after(changes: &[Change], mut present: bool) -> Result<bool, ApplyError> {
    for change in changes {
        if change.announce == present {
            return Err(ApplyError::Misfit(*change));
        }
        present = change.announce;
    }
    Ok(present)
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
