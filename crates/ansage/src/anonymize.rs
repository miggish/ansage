//! Made-up addresses, AS numbers and names for `ansage report --anonymize`.
//!
//! Within one report the same value always gets the same replacement, and an
//! address stays inside the prefixes it was in, so the report still shows how
//! things belong together. The key is random and never leaves the process:
//! nobody can calculate back, and two reports cannot be linked.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use ansage_bgp::wire::{Prefix, Prefix4, Prefix6};

use crate::{
    config::{Community, ExportPolicy, ImportPolicy, LargeCommunityValue, PrefixRange},
    mac::{hmac, random_key},
};

/// A value that can replace what identifies a network in it.
pub trait Anonymize {
    fn anonymize(&mut self, with: &mut Anonymizer);
}

/// One or more AS numbers, which are plain numbers everywhere.
pub trait AsNumbers {
    fn numbers(&mut self) -> &mut [u32];
}

impl AsNumbers for u32 {
    fn numbers(&mut self) -> &mut [u32] {
        std::slice::from_mut(self)
    }
}

impl AsNumbers for Vec<u32> {
    fn numbers(&mut self) -> &mut [u32] {
        self
    }
}

/// Implements [`Anonymize`] for a struct. Every field is either replaced, an
/// AS number or kept: a new one does not compile until someone decides.
macro_rules! anonymize {
    ($type:ident {
        replace: [$($replace:ident),* $(,)?],
        asn: [$($asn:ident),* $(,)?],
        keep: [$($keep:ident),* $(,)?] $(,)?
    }) => {
        impl $crate::anonymize::Anonymize for $type {
            #[allow(unused_variables)]
            fn anonymize(&mut self, with: &mut $crate::anonymize::Anonymizer) {
                let Self { $($replace,)* $($asn,)* $($keep: _,)* } = self;
                $($crate::anonymize::Anonymize::anonymize($replace, with);)*
                $(with.as_numbers($asn);)*
            }
        }
    };
}
pub(crate) use anonymize;

/// An IPv4 range whose addresses say something about their use. Replacements
/// share its first `keep` bits.
struct Range4 {
    net: Ipv4Addr,
    len: u8,
    keep: u8,
}

const fn range4(a: u8, b: u8, c: u8, len: u8, keep: u8) -> Range4 {
    let net = Ipv4Addr::new(a, b, c, 0);
    Range4 { net, len, keep }
}

const SPECIAL4: [Range4; 13] = [
    range4(0, 0, 0, 8, 32),
    range4(10, 0, 0, 8, 8),
    range4(100, 64, 0, 10, 10),
    range4(127, 0, 0, 8, 32),
    range4(169, 254, 0, 16, 16),
    range4(172, 16, 0, 12, 12),
    range4(192, 0, 0, 24, 24),
    range4(192, 0, 2, 24, 24),
    range4(192, 168, 0, 16, 16),
    range4(198, 18, 0, 15, 15),
    range4(198, 51, 100, 24, 24),
    range4(203, 0, 113, 24, 24),
    // Multicast, reserved and broadcast.
    range4(224, 0, 0, 3, 32),
];

/// The same for IPv6; the first match counts.
const SPECIAL6: [(Ipv6Addr, u8, Keep); 11] = [
    (Ipv6Addr::UNSPECIFIED, 128, Keep::Bits(128)),
    (Ipv6Addr::LOCALHOST, 128, Keep::Bits(128)),
    // IPv4-mapped and NAT64.
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96, Keep::Ipv4),
    (
        Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
        96,
        Keep::Ipv4,
    ),
    (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
        Keep::Bits(32),
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        Keep::Bits(20),
    ),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7, Keep::Bits(8)),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        64,
        Keep::Bits(64),
    ),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        10,
        Keep::Bits(10),
    ),
    // Everything public.
    (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3, Keep::Bits(3)),
    // Multicast and what nobody can own.
    (Ipv6Addr::UNSPECIFIED, 0, Keep::Bits(16)),
];

#[derive(Clone, Copy)]
enum Keep {
    Bits(u8),
    /// The last 32 bits are an IPv4 address.
    Ipv4,
}

/// AS numbers are replaced within their range: private ones stay private,
/// and 16-bit ones still fit into a community. 0, 23456, 65535 and
/// 4294967295 are in none and stay.
const AS_RANGES: [(u32, u32); 7] = [
    (1, 23_455),
    (23_457, 64_495),
    // For documentation.
    (64_496, 64_511),
    (64_512, 65_534),
    (65_536, 65_551),
    (65_552, 4_199_999_999),
    (4_200_000_000, 4_294_967_294),
];

pub struct Anonymizer {
    key: [u8; 32],
    drawn: u64,
    /// By the first octet of a public IPv4 address.
    octets: HashMap<u8, u8>,
    asns: HashMap<u32, u32>,
    asns_used: HashSet<u32>,
    filters: HashMap<String, String>,
    interfaces: HashMap<String, String>,
}

impl Anonymizer {
    pub fn new() -> Result<Self, String> {
        random_key().map(Self::with_key)
    }

    pub fn with_key(key: [u8; 32]) -> Self {
        Self {
            key,
            drawn: 0,
            octets: HashMap::new(),
            asns: HashMap::new(),
            asns_used: HashSet::new(),
            filters: HashMap::new(),
            interfaces: HashMap::new(),
        }
    }

    /// The next random number below `end`.
    fn draw(&mut self, end: u32) -> u32 {
        self.drawn += 1;
        let mac = hmac(
            &self.key,
            &[&b"draw"[..], &self.drawn.to_be_bytes()].concat(),
        );
        let number = u64::from_be_bytes(mac[..8].try_into().expect("8 bytes"));
        (number % u64::from(end)) as u32
    }

    /// Flips each of the bits `from..to` or not, depending on the bits before
    /// it (Crypto-PAn). Two addresses that share n bits share n afterwards.
    fn scramble(&self, family: u8, bits: u128, from: u8, to: u8) -> u128 {
        (from..to).fold(bits, |out, i| {
            let before = bits & !(u128::MAX >> i);
            let mac = hmac(
                &self.key,
                &[&[family, i][..], &before.to_be_bytes()].concat(),
            );
            out ^ (u128::from(mac[0] & 1) << (127 - i))
        })
    }

    /// `len` is the length of the prefix that `address` starts, or 32.
    fn ipv4(&mut self, address: Ipv4Addr, len: u8) -> Ipv4Addr {
        let bits = u128::from(address.to_bits()) << 96;
        let special = SPECIAL4.iter().find(|range| {
            let differ = address.to_bits() ^ range.net.to_bits();
            len >= range.len && differ.leading_zeros() >= u32::from(range.len)
        });
        let out = match special {
            Some(range) => self.scramble(4, bits, range.keep, len),
            // Half the internet: names nobody.
            None if len < 8 => bits,
            // The first octet cannot depend on its bits one by one: public
            // addresses would become private ones.
            None => {
                let [first, ..] = address.octets();
                let octet = u128::from(self.octet(first)) << 120;
                octet | (self.scramble(4, bits, 8, len) & (u128::MAX >> 8))
            }
        };
        Ipv4Addr::from_bits((out >> 96) as u32)
    }

    /// Another first octet, from those without a special range.
    fn octet(&mut self, first: u8) -> u8 {
        if let Some(octet) = self.octets.get(&first) {
            return *octet;
        }
        let public = |o: &u8| {
            SPECIAL4
                .iter()
                .all(|r| r.len < 8 || r.net.octets()[0] != *o)
        };
        let mut free: Vec<u8> = (1..224).filter(public).collect();
        let all = free.clone();
        free.retain(|o| !self.octets.values().any(|used| used == o));
        // A few more can be asked for than there are. The bits after a shared
        // octet still depend on the original one.
        let free = if free.is_empty() { all } else { free };
        let octet = free[self.draw(free.len() as u32) as usize];
        self.octets.insert(first, octet);
        octet
    }

    fn ipv6(&mut self, address: Ipv6Addr, len: u8) -> Ipv6Addr {
        let bits = address.to_bits();
        let keep = SPECIAL6.iter().find_map(|(net, net_len, keep)| {
            let differ = bits ^ net.to_bits();
            (len >= *net_len && differ.leading_zeros() >= u32::from(*net_len)).then_some(*keep)
        });
        match keep {
            Some(Keep::Ipv4) => {
                let inner = self.ipv4(Ipv4Addr::from_bits(bits as u32), len - 96);
                let outer = bits & !u128::from(u32::MAX);
                Ipv6Addr::from_bits(outer | u128::from(inner.to_bits()))
            }
            Some(Keep::Bits(keep)) => Ipv6Addr::from_bits(self.scramble(6, bits, keep, len)),
            None => address,
        }
    }

    fn asn(&mut self, asn: u32) -> u32 {
        if let Some(other) = self.asns.get(&asn) {
            return *other;
        }
        let Some((first, last)) = AS_RANGES.iter().find(|(a, b)| (*a..=*b).contains(&asn)) else {
            return asn;
        };
        // Ends: a range has at least as many numbers as were asked for.
        let other = loop {
            let other = first + self.draw(last - first + 1);
            if self.asns_used.insert(other) {
                break other;
            }
        };
        self.asns.insert(asn, other);
        other
    }

    pub fn as_numbers(&mut self, numbers: &mut impl AsNumbers) {
        for asn in numbers.numbers() {
            *asn = self.asn(*asn);
        }
    }

    pub fn filter(&mut self, name: &str) -> String {
        numbered(&mut self.filters, "filter", name)
    }

    pub fn interface(&mut self, name: &str) -> String {
        numbered(&mut self.interfaces, "interface", name)
    }
}

fn numbered(names: &mut HashMap<String, String>, kind: &str, name: &str) -> String {
    let next = names.len() + 1;
    let name = names.entry(name.into());
    name.or_insert_with(|| format!("{kind}-{next}")).clone()
}

impl<T: Anonymize> Anonymize for Option<T> {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        self.iter_mut().for_each(|value| value.anonymize(with));
    }
}

impl<T: Anonymize> Anonymize for Vec<T> {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        self.iter_mut().for_each(|value| value.anonymize(with));
    }
}

impl Anonymize for Ipv4Addr {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        *self = with.ipv4(*self, 32);
    }
}

impl Anonymize for Ipv6Addr {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        *self = with.ipv6(*self, 128);
    }
}

impl Anonymize for IpAddr {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        match self {
            Self::V4(address) => address.anonymize(with),
            Self::V6(address) => address.anonymize(with),
        }
    }
}

impl Anonymize for SocketAddr {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        let mut address = self.ip();
        address.anonymize(with);
        self.set_ip(address);
    }
}

impl Anonymize for Prefix {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        let same = "the length did not change";
        *self = match *self {
            Self::V4(p) => {
                let address = with.ipv4(p.addr(), p.prefix_len());
                Self::V4(Prefix4::new(address, p.prefix_len()).expect(same))
            }
            Self::V6(p) => {
                let address = with.ipv6(p.addr(), p.prefix_len());
                Self::V6(Prefix6::new(address, p.prefix_len()).expect(same))
            }
        };
    }
}

anonymize!(PrefixRange {
    replace: [prefix],
    asn: [],
    keep: [min_len, max_len],
});

impl Anonymize for Community {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        self.0 = with.asn(self.0 >> 16) << 16 | self.0 & 0xffff;
    }
}

impl Anonymize for LargeCommunityValue {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        self.0.global_admin = with.asn(self.0.global_admin);
    }
}

impl Anonymize for ImportPolicy {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        match self {
            Self::None | Self::All => {}
            Self::Filter(name) => *name = with.filter(name),
        }
    }
}

impl Anonymize for ExportPolicy {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        match self {
            Self::Own | Self::None => {}
            Self::Filter(name) => *name = with.filter(name),
        }
    }
}

#[cfg(test)]
mod tests;
