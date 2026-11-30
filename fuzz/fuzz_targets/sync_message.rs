//! A roster-sync message, from any member in session. One that reads writes
//! back as the same bytes: the format has one spelling per message.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(message) = roster_sync::message::Message::decode(data) {
        assert_eq!(message.encode(), data, "one message, one byte sequence");
    }
});
