//! What a light member reads from a member over the lookup channel: a message
//! (a question, or an answer and its kind), a footing, a chain of roots, an
//! answer about policy leaves (`access-control` D16).
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = light_node::lookup::Message::decode(data);
    let _ = light_node::lookup::Footing::decode(data);
    let _ = light_node::lookup::decode_roots(data);
    let _ = light_node::lookup::PolicyAnswer::decode(data);
});
