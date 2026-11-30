//! What a device keeps of the relay moves it has seen: local, never signed.
//!
//! # Why a device keeps anything of its own
//!
//! A move signed by an admin names the relay it replaces as being left, and
//! everyone stays on that one until the transition's end (`state.rs`,
//! `moves_without_transition`). That is what keeps the founder able to reach
//! every device while the move is under way: if the admin who signed it was
//! turned, and its relay drops the founder's sessions, the founder's revocation
//! and its move back still travel on the relay being left.
//!
//! The roster cannot judge time, though, and the end is the signer's to write:
//! - **dated in the past**, a move by a turned admin would end the moment it is
//!   held;
//! - **chained**, two moves in a row (the good relay to `a`, then `a` to `b`)
//!   would name `a` as being left by the second, and everyone would spend the
//!   transition on a relay of the admin's.
//!
//! So each device holds the relay it was on when it first saw a move, for at
//! least one window from that moment, whatever the signed end says. A newer
//! move seen while that holds does not take it over. A move with no transition
//! is the founder's alone, and is followed as signed: it clears what is held.
//!
//! What this buys is a floor, the same on every device: **the founder has at
//! least one window, from the first admin move a device sees, to correct it.**
//!
//! # What is not here
//!
//! Persistence is the caller's: [`HeldMove::encode`] and [`HeldMove::decode`]
//! give a few bytes to keep beside the network. A device that lost them holds
//! the next move it sees from then, which is the same floor counted later.

use crate::prelude::*;
use crate::types::{Leaving, NetworkParams};

/// The relay moves a device has seen, and the relay it holds while one lasts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeldMove {
    /// The signed relay being left, as last seen.
    seen: Option<Leaving>,
    /// The relay this device stays on, and until when by its own clock.
    held: Option<Leaving>,
}

impl HeldMove {
    /// Takes in the parameters as they are at `now`, a transition lasting at
    /// least `window_ms` from when it is first seen.
    ///
    /// Returns whether anything held changed, so a caller writes only then.
    pub fn observe(&mut self, params: &NetworkParams, now: u64, window_ms: u64) -> bool {
        if params.leaving == self.seen {
            return false;
        }
        let before = self.clone();
        self.seen.clone_from(&params.leaving);
        match (&params.leaving, self.held.as_mut().filter(|held| now < held.until)) {
            // The founder's move, at once: nothing is left, nothing is held.
            (None, _) => self.held = None,
            // A move back to the relay held: this device is already where the
            // network now is, and stays, for as long as the signed transition
            // would have sent it to the relay being left.
            (Some(signed), Some(held)) if Some(&held.relay) == params.relay.as_ref() => {
                held.until = held.until.max(signed.until);
            }
            // Any other move while one holds takes nothing over.
            (Some(_), Some(_)) => {}
            (Some(signed), None) => {
                self.held = Some(Leaving {
                    relay: signed.relay.clone(),
                    until: signed.until.max(now.saturating_add(window_ms)),
                });
            }
        }
        *self != before
    }

    /// The relay being left as this device follows it at `now`: the one held
    /// while it lasts, none where the network is back on it, and the signed
    /// one otherwise.
    #[must_use]
    pub fn leaving_at<'a>(&'a self, params: &'a NetworkParams, now: u64) -> Option<&'a Leaving> {
        match &self.held {
            Some(held) if now < held.until => {
                (Some(&held.relay) != params.relay.as_ref()).then_some(held)
            }
            _ => params.leaving_at(now),
        }
    }

    /// The parameters as this device follows them at `now`: the relay being
    /// left replaced by the one held while it lasts.
    ///
    /// For what reads [`NetworkParams::leaving_at`] to decide where to be, the
    /// transport above all. Never signed, never sent: these are not the
    /// network's parameters, only this device's way of following them.
    #[must_use]
    pub fn applied(&self, params: &NetworkParams, now: u64) -> NetworkParams {
        let mut followed = params.clone();
        followed.leaving = self.leaving_at(params, now).cloned();
        followed
    }

    /// A few bytes to keep beside the network: two arrays, each empty for
    /// nothing or the relay and its end.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = crate::cbor::Writer::new();
        writer.array(2);
        for leaving in [&self.seen, &self.held] {
            match leaving {
                None => {
                    writer.array(0);
                }
                Some(leaving) => {
                    writer.array(2).str(&leaving.relay).u64(leaving.until);
                }
            }
        }
        writer.finish()
    }

    /// What [`Self::encode`] wrote, or nothing held where the bytes are not
    /// that: a device that cannot read what it kept holds the next move it sees.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Self {
        Self::try_decode(bytes).unwrap_or_default()
    }

    fn try_decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = crate::cbor::Reader::new(bytes);
        if reader.array(2, "held move").ok()? != 2 {
            return None;
        }
        let mut one = || -> Option<Option<Leaving>> {
            match reader.array(2, "held relay").ok()? {
                0 => Some(None),
                2 => {
                    let relay =
                        reader.str(crate::limits::MAX_RELAY_LEN, "held relay").ok()?.to_owned();
                    let until = reader.u64().ok()?;
                    Some(Some(Leaving { relay, until }))
                }
                _ => None,
            }
        };
        let seen = one()?;
        let held = one()?;
        reader.finish().ok()?;
        Some(Self { seen, held })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test reports failure by panicking")]
mod tests {
    use super::*;

    const DAY: u64 = 86_400_000;
    const WINDOW: u64 = 7 * DAY;

    fn on(relay: &str) -> NetworkParams {
        NetworkParams::with_relay(
            crate::types::FounderKeys::new([1; 32], [2; 32]).unwrap(),
            vec![0xfd, 0, 0, 0, 0, 0, 0, 0],
            Some(relay),
            "example.internal",
            0,
        )
        .unwrap()
    }

    /// **A move dated in the past still keeps the old relay a window** from
    /// when this device saw it.
    #[test]
    fn a_backdated_move_keeps_the_old_relay_for_a_window() {
        let now = 100 * DAY;
        let moved = on("https://good.example").moving_to("https://evil.example", DAY).unwrap();
        assert!(moved.leaving_at(now).is_none(), "signed, it ended long ago");

        let mut held = HeldMove::default();
        assert!(held.observe(&moved, now, WINDOW));
        let leaving = held.leaving_at(&moved, now + 6 * DAY).unwrap();
        assert_eq!(leaving.relay, "https://good.example", "still on the good relay");
        assert!(held.leaving_at(&moved, now + WINDOW).is_none(), "and off it after a window");
    }

    /// **A second move while the first holds does not take it over**: the
    /// relay held is still the one this device was on before either.
    #[test]
    fn a_chained_move_does_not_take_over_what_is_held() {
        let now = 100 * DAY;
        let first = on("https://good.example").moving_to("https://a.example", now).unwrap();
        let mut held = HeldMove::default();
        held.observe(&first, now, WINDOW);

        let second = first.moving_to("https://b.example", now + DAY).unwrap();
        assert_eq!(second.leaving.as_ref().unwrap().relay, "https://a.example", "as signed");
        held.observe(&second, now + DAY, WINDOW);
        let followed = held.applied(&second, now + 2 * DAY);
        assert_eq!(followed.leaving_at(now + 2 * DAY).unwrap().relay, "https://good.example");
        assert_eq!(followed.relay.as_deref(), Some("https://b.example"), "the relay as signed");
    }

    /// **The founder's move at once is followed as signed**: nothing is held.
    #[test]
    fn a_move_with_no_transition_clears_what_is_held() {
        let now = 100 * DAY;
        let moved = on("https://good.example").moving_to("https://evil.example", now).unwrap();
        let mut held = HeldMove::default();
        held.observe(&moved, now, WINDOW);
        let back = moved.switching_to("https://good2.example").unwrap();
        assert!(held.observe(&back, now + DAY, WINDOW));
        assert!(held.leaving_at(&back, now + DAY).is_none(), "at once, as the founder said");
    }

    /// **A move back to the relay held is not a reason to leave it**: the
    /// signed transition would send everyone to the relay being left, which is
    /// the one moved to before. This device stays where it is, for as long.
    #[test]
    fn a_move_back_to_the_held_relay_keeps_this_device_on_it() {
        let now = 100 * DAY;
        let moved = on("https://good.example").moving_to("https://evil.example", now).unwrap();
        let mut held = HeldMove::default();
        held.observe(&moved, now, WINDOW);
        let back = moved.moving_to("https://good.example", now + 6 * DAY).unwrap();
        assert_eq!(back.leaving.as_ref().unwrap().relay, "https://evil.example", "as signed");
        held.observe(&back, now + 6 * DAY, WINDOW);

        for at in [now + 6 * DAY, now + 8 * DAY, now + 12 * DAY] {
            assert!(held.leaving_at(&back, at).is_none(), "on the good relay at {at}");
        }
        assert!(held.leaving_at(&back, now + 14 * DAY).is_none(), "and after, with nothing left");
    }

    /// Seeing the same parameters again changes nothing, and asks for no write.
    #[test]
    fn the_same_parameters_change_nothing() {
        let now = 100 * DAY;
        let moved = on("https://good.example").moving_to("https://evil.example", now).unwrap();
        let mut held = HeldMove::default();
        assert!(held.observe(&moved, now, WINDOW));
        assert!(!held.observe(&moved, now + DAY, WINDOW), "already seen");
        assert!(!HeldMove::default().observe(&on("https://good.example"), now, WINDOW));
    }

    /// What is kept reads back, and what cannot be read is nothing held.
    #[test]
    fn what_is_kept_reads_back() {
        let now = 100 * DAY;
        let moved = on("https://good.example").moving_to("https://evil.example", now).unwrap();
        let mut held = HeldMove::default();
        held.observe(&moved, now, WINDOW);
        assert_eq!(HeldMove::decode(&held.encode()), held);
        assert_eq!(HeldMove::decode(&HeldMove::default().encode()), HeldMove::default());
        assert_eq!(HeldMove::decode(b"not cbor"), HeldMove::default());
    }
}
