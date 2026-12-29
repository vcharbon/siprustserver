//! An echo peer's policy, pure: which messages it keeps, which inbound
//! message draws an echo of which, and when it stops. The peer sends its final
//! to an INVITE again on every ACK of it ([`ExchangeId::Handshake`]), and a
//! request again on every final to it (its [`TxnId`]). No echo leaves later than
//! 64·T1 past the message's first send, as no compliant sender repeats one
//! after it (RFC 3261 §13.3.1.4, §17.1.2.2). A compliant answerer answers a
//! peer's copies of one message up to the ladder's re-sends at any pace and
//! past them at most one per T1 within 64·T1 (§13.3.1.4, §17.2.1, §17.2.2;
//! ADR-0063 §1), so the echoes of one message stay under [`ECHO_CAP`]:
//! reaching it is an overrun, the answerer looping with the peer. An INVITE a
//! non-2xx final answered is echoed only within [`REFUSED_INVITE_WINDOW`] of
//! that final: its answerer keeps the transaction only T4 past the ACK
//! (§17.2.1, Timer I), and a copy after it is a new INVITE. A request a 481
//! answered is never echoed: its answerer holds nothing the request names
//! (§12.2.2) and may answer each copy as a stateless UAS does (§8.2.7,
//! ADR-0063 §1), one answer per copy.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use sip_message::exchange::{ExchangeId, TxnId};
use sip_message::sniff::Identity;
use tokio::time::Instant;

use crate::rfc_timers::SIXTY_FOUR_T1;

/// The echoes of one message, at most: above the 2xx ladder's 10 re-sends
/// plus one copy per T1 over 64·T1 at the slowest [`ECHO_PACES`] (about 64).
pub const ECHO_CAP: u32 = 80;

/// How long an echo peer waits before each echo: at once, or just past T1,
/// where a compliant answerer answers every copy until 64·T1.
pub const ECHO_PACES: [Duration; 2] = [Duration::ZERO, Duration::from_millis(600)];

/// How long past its first non-2xx final an INVITE is still echoed: well
/// inside the answerer's T4 (5 s) past the ACK, a held copy's delay included.
pub const REFUSED_INVITE_WINDOW: Duration = Duration::from_secs(1);

/// The final of a request naming no dialog or transaction its answerer holds
/// (RFC 3261 §12.2.2): no echo.
const NAMES_NOTHING: u16 = 481;

/// What one inbound message makes the echo peer do.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict<P> {
    /// Send this kept message again.
    Echo(P),
    /// The peer's first echo past [`ECHO_CAP`] of a message, of the message
    /// named: none is sent, now or for any later reaction.
    Overrun(P),
    None,
}

/// One echo peer's kept messages, each kept as a `P`, and the echoes each
/// drew.
#[derive(Debug)]
pub struct EchoPolicy<P> {
    /// Each kept message as last sent, and when it was first sent.
    sent: HashMap<u64, (P, Instant)>,
    echoes: HashMap<u64, u32>,
    /// When the peer's INVITE first drew a non-2xx final, by its key.
    refused: HashMap<u64, Instant>,
    overrun: bool,
}

impl<P> Default for EchoPolicy<P> {
    fn default() -> Self {
        Self {
            sent: HashMap::new(),
            echoes: HashMap::new(),
            refused: HashMap::new(),
            overrun: false,
        }
    }
}

/// The key a kept message and the reactions to it share.
fn key_of(exchange: ExchangeId<'_>) -> u64 {
    let mut h = DefaultHasher::new();
    exchange.hash(&mut h);
    h.finish()
}

impl<P: Clone> EchoPolicy<P> {
    /// Keep the message of identity `id` the peer sends, as `keep` makes it,
    /// when a reaction to it is echoed: a final to an INVITE, or a request
    /// other than ACK. Sent again at a later `now`, it keeps its first instant.
    pub fn on_outbound(&mut self, id: &Identity<'_>, now: Instant, keep: impl FnOnce() -> P) {
        let key = match (id.status, id.method) {
            (Some(status), _) if status >= 200 && id.cseq_method == Some("INVITE") => {
                ExchangeId::of(id)
            }
            (None, Some(method)) if method != "ACK" => TxnId::of(id).map(ExchangeId::Transaction),
            _ => None,
        };
        if let Some(key) = key {
            let key = key_of(key);
            let first = self.sent.get(&key).map_or(now, |(_, first)| *first);
            self.sent.insert(key, (keep(), first));
        }
    }

    /// The echo the inbound message of identity `id`, taken at `now`, draws of
    /// a peer that echoes after `pace`: an ACK of a kept final, or a final to a
    /// kept request.
    pub fn on_inbound(&mut self, id: &Identity<'_>, now: Instant, pace: Duration) -> Verdict<P> {
        let key = match (id.method, id.status) {
            (Some("ACK"), _) => ExchangeId::of(id),
            (None, Some(NAMES_NOTHING)) => None,
            (None, Some(status)) if status >= 200 => TxnId::of(id).map(ExchangeId::Transaction),
            _ => None,
        };
        let Some(key) = key.map(key_of) else { return Verdict::None };
        let refused = id.cseq_method == Some("INVITE") && id.status.is_some_and(|s| s >= 300);
        if refused && self.past_refusal_window(key, now) {
            return Verdict::None;
        }
        let Some((sent, first)) = self.sent.get(&key).cloned() else { return Verdict::None };
        if now + pace > first + SIXTY_FOUR_T1 {
            return Verdict::None;
        }
        let echoes = self.echoes.entry(key).or_default();
        *echoes += 1;
        match (*echoes <= ECHO_CAP, self.overrun) {
            (true, _) => Verdict::Echo(sent),
            (false, false) => {
                self.overrun = true;
                Verdict::Overrun(sent)
            }
            (false, true) => Verdict::None,
        }
    }

    /// Whether `now` is past [`REFUSED_INVITE_WINDOW`] from the first non-2xx
    /// final to the INVITE of `key`, this one marking it when first.
    fn past_refusal_window(&mut self, key: u64, now: Instant) -> bool {
        let first = *self.refused.entry(key).or_insert(now);
        now.duration_since(first) > REFUSED_INVITE_WINDOW
    }
}
