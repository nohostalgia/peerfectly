//! Catching up with roots by their names, in pieces (`light-streaming` D3).
//!
//! Handed the names of roots — by a full member answering the roots after the
//! one this member holds, or pushing one it took — a light member asks for each
//! root it does not hold, piece by piece, and reads it as it comes
//! (`roster::stream`): one root at a time, and never one whole.
//! - A root it holds — its current one, or one set aside — is not asked for.
//! - Once a root's head is read, the member says whether it wants the root at
//!   all: one it holds, refuses, or cannot place yet is not read further.
//! - A root read to its end, its signature verified over every byte, is offered
//!   to the member as any root is.
//! - A root that follows one not held yet waits until the others are taken, and
//!   is tried once more; one still waiting then says the chain is needed.
//! - A root the peer no longer holds, or that does not read, is left: nothing
//!   of it is kept.
//!
//! The same for every path: the lookup channel ([`crate::engine`]), a board's
//! session opening ([`crate::sessions`]), and a computer's transport.
//!
//! Uses `core` and `alloc` only, so it runs on a microcontroller.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use roster::light::RootOutcome;
use roster::member::LightMember;
use roster::stream::{RootReader, Step};

use crate::lookup::Named;

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Ask for the stream `stream` from `at` on, and hand what comes to
    /// [`Catching::piece`].
    Ask {
        /// The stream's id.
        stream: [u8; 32],
        /// The first byte asked for.
        at: u32,
    },
    /// Nothing more to ask.
    Done,
}

/// The root being read: its name, the reader, and whether its head was judged.
#[derive(Debug)]
struct Reading {
    named: Named,
    reader: RootReader,
    judged: bool,
}

/// Roots being caught up with, one at a time.
#[derive(Debug)]
pub struct Catching {
    /// Those still to ask for, oldest first.
    queue: VecDeque<Named>,
    /// Those that followed a root not held, tried again once the queue is
    /// through.
    waiting: Vec<Named>,
    /// Whether those waiting were tried again.
    retried: bool,
    /// The one being read.
    reading: Option<Reading>,
    /// The most bytes a head may take.
    room: usize,
    /// Whether any root was taken: adopted, switched to, or set aside.
    taken: bool,
    /// Whether the peer no longer held one it named.
    missing: bool,
}

impl Catching {
    /// Catching up with `names`, oldest first, giving each root's head at most
    /// `room` bytes.
    #[must_use]
    pub fn new(names: Vec<Named>, room: usize) -> Self {
        Self {
            queue: names.into(),
            waiting: Vec::new(),
            retried: false,
            reading: None,
            room,
            taken: false,
            missing: false,
        }
    }

    /// Whether any root was taken.
    #[must_use]
    pub const fn taken(&self) -> bool {
        self.taken
    }

    /// Whether a root still follows one not held: the roots before the names
    /// given are needed.
    #[must_use]
    pub fn waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Whether the peer no longer held a root it named.
    #[must_use]
    pub const fn missing(&self) -> bool {
        self.missing
    }

    /// Lets go of the root being read, its head and hasher, and puts its name
    /// back first among those to ask for: read again from its start at the
    /// next [`Self::next`], unless held by then. What a reading put aside for
    /// another gives back ([`crate::sessions`]).
    pub fn pause(&mut self) {
        if let Some(reading) = self.reading.take() {
            self.queue.push_front(reading.named);
        }
    }

    /// The next ask, or [`Next::Done`].
    pub fn next(&mut self, member: &LightMember) -> Next {
        if let Some(reading) = &self.reading {
            return ask(reading);
        }
        loop {
            let Some(named) = self.queue.pop_front() else {
                // Those waiting, once more, where anything was taken since.
                if !self.retried && self.taken && !self.waiting.is_empty() {
                    self.retried = true;
                    self.queue.extend(self.waiting.drain(..));
                    continue;
                }
                return Next::Done;
            };
            if member.holds(&named.root) {
                continue;
            }
            let reading = Reading {
                named,
                reader: member.reader(Some(named.stream), self.room),
                judged: false,
            };
            let next = ask(&reading);
            self.reading = Some(reading);
            return next;
        }
    }

    /// A piece of the stream asked for, as the peer answered it: empty where
    /// it no longer holds the root. The next ask, or [`Next::Done`].
    pub fn piece(&mut self, member: &mut LightMember, bytes: &[u8]) -> Next {
        let Some(mut reading) = self.reading.take() else { return self.next(member) };
        if bytes.is_empty() {
            self.missing = true;
            return self.next(member);
        }
        let Ok(step) = reading.reader.take(bytes) else {
            // Not the root named, or not one at all: nothing of it is kept.
            return self.next(member);
        };
        if !reading.judged
            && let Some(head) = reading.reader.head()
        {
            reading.judged = true;
            if head.root != reading.named.root {
                return self.next(member);
            }
            match member.prejudge(head) {
                Some(RootOutcome::NeedsChain) => {
                    self.waiting.push(reading.named);
                    return self.next(member);
                }
                Some(_) => return self.next(member),
                None => {}
            }
        }
        match step {
            Step::More => {
                let next = ask(&reading);
                self.reading = Some(reading);
                next
            }
            Step::Done => {
                let named = reading.named;
                if let Some(read) = reading.reader.finish() {
                    match member.offer_read(&read) {
                        RootOutcome::Adopted | RootOutcome::Switched | RootOutcome::KeptAside => {
                            self.taken = true;
                        }
                        RootOutcome::NeedsChain => self.waiting.push(named),
                        RootOutcome::AlreadyKnown | RootOutcome::Refused(_) => {}
                    }
                }
                self.next(member)
            }
        }
    }
}

/// The ask that continues `reading`.
fn ask(reading: &Reading) -> Next {
    Next::Ask {
        stream: reading.named.stream,
        at: u32::try_from(reading.reader.taken()).unwrap_or(u32::MAX),
    }
}
