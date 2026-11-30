//! A frame of the binding, from a peer in session.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = transport_wire::frame::Frame::decode(data);
});
