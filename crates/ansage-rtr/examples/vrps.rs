//! Measures the VRP table with a real data set, e.g. from
//! <https://console.rpki-client.org/vrps.csv> (lines of
//! `AS13335,1.0.0.0/24,24,...`):
//!
//! `cargo run --release --example vrps vrps.csv`
//!
//! glibc keeps freed blocks for later. For the memory of the table alone, set
//! `MALLOC_MMAP_THRESHOLD_=1048576`.

use std::{
    error::Error,
    hash::{BuildHasher, RandomState},
    hint::black_box,
    time::Instant,
};

use ansage_rtr::{
    session::{Change, Update},
    table::{Validity, VrpTable},
    wire::Vrp,
};

fn parse(line: &str) -> Option<Vrp> {
    let mut fields = line.split(',');
    Some(Vrp {
        asn: fields.next()?.strip_prefix("AS")?.parse().ok()?,
        prefix: fields.next()?.parse().ok()?,
        max_len: fields.next()?.parse().ok()?,
    })
}

/// A memory value of this process in KiB (Linux).
fn memory(name: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|l| l.strip_prefix(name));
    line.and_then(|l| l.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args().nth(1).ok_or("usage: vrps FILE.csv")?;
    let mut vrps: Vec<Vrp> = std::fs::read_to_string(path)?
        .lines()
        .filter_map(parse)
        .collect();
    // The same VRP can come from several trust anchors.
    vrps.sort_unstable();
    vrps.dedup();
    // Neither the cache nor neighbors send in the order of the table.
    let hasher = RandomState::new();
    vrps.sort_by_cached_key(|v| hasher.hash_one(v));

    let before = memory("VmRSS:");
    let input = vrps.clone();
    let start = Instant::now();
    let (table, _) = VrpTable::default().apply(Update::Full(input))?;
    println!("load      {:?}, VRPs {:?}", start.elapsed(), table.len());
    let table_kib = memory("VmRSS:").saturating_sub(before);
    println!("memory    {table_kib} KiB for the table");

    // Withdraws about 100 VRPs spread over the table.
    let changes: Vec<Change> = vrps
        .iter()
        .step_by((vrps.len() / 100).max(1))
        .map(|&vrp| Change {
            announce: false,
            vrp,
        })
        .collect();
    let start = Instant::now();
    let (_, affected) = table.apply(Update::Changes(changes))?;
    println!("update    {:?}, {} VRPs", start.elapsed(), affected.len());

    let mut valid = 0;
    let start = Instant::now();
    for vrp in &vrps {
        valid += usize::from(table.validate(&vrp.prefix, Some(vrp.asn)) == Validity::Valid);
    }
    let each = start.elapsed() / u32::try_from(vrps.len().max(1))?;
    println!("validate  {each:?} per route, {valid} valid");

    let start = Instant::now();
    for vrp in &vrps {
        black_box(affected.contains(&vrp.prefix));
    }
    println!("affected  {:?} for all prefixes", start.elapsed());
    Ok(())
}
