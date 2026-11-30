//! What a peer shows as a session opens: its evidence, or its compact
//! evidence, judged by light members holding no roster.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = roster::membership::Evidence::from_bytes(data);
    let _ = roster::membership::Shown::from_bytes(data);
});
