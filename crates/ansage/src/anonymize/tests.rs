use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// With several keys, as one alone can be right by chance.
fn anonymizers() -> impl Iterator<Item = Anonymizer> {
    (0..20).map(|key| Anonymizer::with_key([key; 32]))
}

fn replaced<T: Anonymize + Clone>(value: &T, with: &mut Anonymizer) -> T {
    let mut value = value.clone();
    value.anonymize(with);
    value
}

fn contains(prefix: Prefix, address: IpAddr) -> bool {
    let (net, address, bits) = match (prefix, address) {
        (Prefix::V4(p), IpAddr::V4(a)) => (
            u128::from(p.addr().to_bits()) << 96,
            u128::from(a.to_bits()) << 96,
            p.prefix_len(),
        ),
        (Prefix::V6(p), IpAddr::V6(a)) => (p.addr().to_bits(), a.to_bits(), p.prefix_len()),
        _ => return false,
    };
    (net ^ address).leading_zeros() >= u32::from(bits)
}

#[test]
fn what_an_address_is_for_stays_visible() {
    // An address and the range its replacement is in.
    let ranges = [
        ("10.1.2.3", "10.0.0.0/8"),
        ("100.64.1.2", "100.64.0.0/10"),
        ("169.254.7.7", "169.254.0.0/16"),
        ("172.31.0.9", "172.16.0.0/12"),
        ("192.0.2.77", "192.0.2.0/24"),
        ("192.168.1.1", "192.168.0.0/16"),
        ("198.51.100.4", "198.51.100.0/24"),
        ("203.0.113.5", "203.0.113.0/24"),
        ("2001:db8:1::5", "2001:db8::/32"),
        ("fd12:3456:789a::1", "fd00::/8"),
        ("fe80::1:2", "fe80::/64"),
        ("2a02:1234::1", "2000::/3"),
        ("::ffff:10.1.2.3", "::ffff:10.0.0.0/104"),
        ("64:ff9b::192.168.1.1", "64:ff9b::192.168.0.0/112"),
    ];
    for (address, range) in ranges {
        let mut changed = false;
        for mut with in anonymizers() {
            let out = replaced(&ip(address), &mut with);
            assert!(contains(range.parse().unwrap(), out), "{address}: {out}");
            changed |= out != ip(address);
        }
        assert!(changed, "{address} is never replaced");
    }
    let same = [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.5",
        "255.255.255.255",
        "::",
        "::1",
    ];
    for mut with in anonymizers() {
        for address in same {
            assert_eq!(replaced(&ip(address), &mut with), ip(address));
        }
        for prefix in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/8",
            "fe80::/10",
            "128.0.0.0/1",
        ] {
            let prefix: Prefix = prefix.parse().unwrap();
            assert_eq!(replaced(&prefix, &mut with), prefix);
        }
    }
}

/// Also next to private ranges, where few bits differ.
#[test]
fn public_addresses_become_other_public_ones() {
    let special = |address: Ipv4Addr| {
        let differ = |r: &Range4| address.to_bits() ^ r.net.to_bits();
        SPECIAL4
            .iter()
            .any(|r| differ(r).leading_zeros() >= u32::from(r.len))
    };
    for mut with in anonymizers() {
        let mut seen = HashSet::new();
        for first in 1..224 {
            for address in [
                Ipv4Addr::new(first, 0, 1, 9),
                Ipv4Addr::new(first, 200, 7, 7),
            ] {
                if special(address) {
                    continue;
                }
                let out = replaced(&address, &mut with);
                assert!(!special(out), "{address} became {out}");
                assert!(seen.insert(out), "{out} twice");
            }
        }
    }
}

#[test]
fn addresses_stay_in_their_prefixes_and_out_of_others() {
    let prefixes = [
        "8.0.0.0/8",
        "8.8.0.0/16",
        "8.8.8.0/24",
        "8.8.9.0/24",
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.1.128.0/17",
        "192.168.0.0/16",
        "2a02:1200::/29",
        "2a02:1234::/32",
        "2a02:1234:5::/48",
        "2001:db8:1::/48",
        "fd12:3456:789a::/48",
    ];
    let addresses = [
        "8.8.8.8",
        "8.8.9.1",
        "8.9.0.1",
        "9.9.9.9",
        "10.1.0.1",
        "10.1.200.1",
        "10.2.0.1",
        "192.168.3.4",
        "2a02:1234:5::1",
        "2a02:1234:6::1",
        "2a02:1207::1",
        "2001:db8:1::1",
        "2001:db8:2::1",
        "fd12:3456:789a::1",
        "fd12:3456:789b::1",
    ];
    let prefixes = prefixes.map(|p| p.parse::<Prefix>().unwrap());
    for mut with in anonymizers() {
        for prefix in prefixes {
            let other = replaced(&prefix, &mut with);
            assert_eq!(other.prefix_len(), prefix.prefix_len());
            for address in addresses.map(ip) {
                assert_eq!(
                    contains(prefix, address),
                    contains(other, replaced(&address, &mut with)),
                    "{prefix} {address}"
                );
            }
        }
    }
}

#[test]
fn as_numbers_stay_in_their_range_and_apart() {
    let mut with = Anonymizer::with_key([1; 32]);
    for (first, last) in AS_RANGES {
        // All of a small range: every number is used once.
        for asn in first..=last.min(first + 15) {
            let other = with.asn(asn);
            assert!((first..=last).contains(&other), "{asn} became {other}");
            assert_eq!(with.asn(asn), other);
        }
    }
    let others: HashSet<_> = with.asns.values().collect();
    assert_eq!(others.len(), with.asns.len());
    for asn in [0, 23_456, 65_535, u32::MAX] {
        assert_eq!(with.asn(asn), asn);
    }
}

#[test]
fn communities_follow_their_as_and_well_known_ones_stay() {
    let mut with = Anonymizer::with_key([2; 32]);
    let asn = with.asn(3320);
    assert_ne!(asn, 3320);
    let community = replaced(&Community(3320 << 16 | 200), &mut with);
    assert_eq!(community, Community(asn << 16 | 200));
    // GRACEFUL_SHUTDOWN.
    let drain = Community(0xffff_0000);
    assert_eq!(replaced(&drain, &mut with), drain);
}

#[test]
fn reports_cannot_be_linked() {
    let address = ip("2a02:1234:5::1");
    let two = [(); 2].map(|()| replaced(&address, &mut Anonymizer::new().unwrap()));
    assert_ne!(two[0], two[1]);
}
