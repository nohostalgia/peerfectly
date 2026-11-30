//! A root, as a peer or a delivery offers one. A root that reads is canonical,
//! so it writes back as exactly the bytes it was read from.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(root) = roster::snapshot::RawSnapshot::decode(data) {
        assert_eq!(root.to_bytes(), data, "a root reads back as it was written");
        let _ = root.body().named_key();
    }
});
