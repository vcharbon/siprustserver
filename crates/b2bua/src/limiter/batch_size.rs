//! How much one release or refresh request carries: at most a number of calls
//! and [`MAX_BYTES`] of body, and less after a refusal.
//!
//! A refused batch is sent again in halves, so a call whose name the limiter
//! refuses is alone within a few requests, and is given up once refused alone
//! [`REFUSALS_ALONE`] times: it holds the calls behind it no longer. An
//! accepted batch doubles the next one.

use crate::limiter::LimiterHeld;

/// Most body bytes one request carries, a lone call's aside: a twentieth of
/// what the limiter reads ([`http_net::MAX_BODY_BYTES`]).
const MAX_BYTES: usize = http_net::MAX_BODY_BYTES / 20;

/// How many refusals of a call sent alone give it up.
const REFUSALS_ALONE: u32 = 3;

/// What to do with a refused batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// Several calls: send the first half of them at once.
    Halve,
    /// One call: send it again after the backoff.
    Again,
    /// One call, refused alone for the last time: give it up.
    GiveUp,
}

/// The size of the next batch.
pub(super) struct BatchSize {
    max: usize,
    calls: usize,
    refused_alone: u32,
}

impl BatchSize {
    /// Batches of at most `max` calls.
    pub(super) fn new(max: usize) -> Self {
        Self { max: max.max(1), calls: max.max(1), refused_alone: 0 }
    }

    /// How many of the calls waiting, each of so many body bytes, the next
    /// batch carries: at least one of them.
    pub(super) fn fits(&self, bytes: impl Iterator<Item = usize>) -> usize {
        let mut total = 0usize;
        bytes
            .take(self.calls)
            .enumerate()
            .take_while(|(i, bytes)| {
                total = total.saturating_add(*bytes);
                *i == 0 || total <= MAX_BYTES
            })
            .count()
    }

    /// The limiter accepted a batch.
    pub(super) fn accepted(&mut self) {
        self.calls = self.calls.saturating_mul(2).min(self.max);
        self.refused_alone = 0;
    }

    /// The limiter refused a batch of `sent` calls.
    pub(super) fn refused(&mut self, sent: usize) -> Refused {
        self.calls = (sent / 2).max(1);
        if sent > 1 {
            return Refused::Halve;
        }
        self.refused_alone = self.refused_alone.saturating_add(1);
        if self.refused_alone < REFUSALS_ALONE {
            return Refused::Again;
        }
        self.refused_alone = 0;
        Refused::GiveUp
    }
}

/// The body bytes a release of `key` takes, its separator included.
pub(super) fn release_bytes(key: &str) -> usize {
    json_bytes(key).saturating_add(1)
}

/// The most body bytes a refresh of `key` holding `held` takes: the key and the
/// ids, and the longest text of the fields around them.
pub(super) fn refresh_bytes(key: &str, held: &LimiterHeld) -> usize {
    const CALL: usize = r#"{"key":,"change":18446744073709551615,"entries":[]},"#.len();
    const ENTRY: usize = r#"{"id":,"limit":-9223372036854775808},"#.len();
    held.entries.iter().fold(json_bytes(key).saturating_add(CALL), |total, entry| {
        total.saturating_add(json_bytes(&entry.id)).saturating_add(ENTRY)
    })
}

/// The most bytes `text` takes as a JSON string (RFC 8259 §7).
fn json_bytes(text: &str) -> usize {
    text.bytes().fold(2, |total: usize, byte| {
        total.saturating_add(match byte {
            b'"' | b'\\' => 2,
            0..=0x1f => 6,
            _ => 1,
        })
    })
}

#[cfg(test)]
mod tests;
