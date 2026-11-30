//! An operation, as a peer offers one: read without panicking, whatever the bytes.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = roster::sign::RawOperation::decode(data);
});
