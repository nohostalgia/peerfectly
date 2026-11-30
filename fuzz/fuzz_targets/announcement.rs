//! A local announcement, from anyone on the same link.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = local_discovery::record::Record::decode(data);
});
