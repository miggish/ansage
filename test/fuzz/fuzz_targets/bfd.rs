#![no_main]
use ansage_bgp::bfd::Packet;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = Packet::decode(data);
});
