//! An enrolment message, from whoever reaches a rendezvous: the relay's
//! operator, anyone who read an invite. One that reads writes back as the same
//! bytes.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(message) = enrollment::exchange::Message::decode(data) {
        assert_eq!(message.encode(), data, "one message, one byte sequence");
    }
});
