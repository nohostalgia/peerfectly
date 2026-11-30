//! An attestation, as an admin's daemon offers it.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = roster::attestation::RawAttestation::decode(data);
});
