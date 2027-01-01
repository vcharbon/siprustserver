//! The ACKs a repeat of a final draws (§6.3), held per dialog.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use scenario_harness::absorption::AckKey;

/// One auto ACK step's emission, held so a later repeat of the final can be
/// answered with the SAME datagram: one ACK, re-sent, by the UAC core for a
/// 2xx (RFC 3261 §13.2.2.4) and by the client transaction for a non-2xx
/// (§17.1.1.2).
#[derive(Debug, Clone)]
pub struct DrawnAck {
    pub step: String,
    pub leg: String,
    pub wire: Vec<u8>,
    pub dst: SocketAddr,
    /// Whether the document states copies of it.
    pub declared: bool,
}

/// The ACK ladders the WIRE draws (§6.3): one ACK per repeat of the 2xx the
/// step's transaction drew, keyed on the dialog
/// [`scenario_harness::absorption`]'s own core keys its ACK cache by.
///
/// A repeat that arrives after the ACK copies the datagram already sent. One
/// that arrives while the ACK is still HELD is owed a copy when the hold ends,
/// where the document states copies: with none stated, one held ACK answers all
/// that came before it, as the caller it models does.
#[derive(Debug, Default)]
pub struct DrawnAcks {
    /// Repeats of a final sighted before its ACK went out.
    owed: BTreeMap<AckKey, u32>,
    /// The ACK already sent for a confirmed dialog.
    sent: BTreeMap<AckKey, DrawnAck>,
}

impl DrawnAcks {
    pub fn new() -> DrawnAcks {
        DrawnAcks::default()
    }

    /// Note the ACK `step` put on the wire for `key`, and answer with the
    /// number of CATCH-UP copies it owes: one per repeat of the final that
    /// arrived while the step was held, none where it states no copies.
    pub fn sent(&mut self, key: AckKey, ack: DrawnAck) -> u32 {
        let owed = self.owed.remove(&key).unwrap_or(0);
        let owed = if ack.declared { owed } else { 0 };
        self.sent.insert(key, ack);
        owed
    }

    /// A repeat of a 2xx was sighted: the ACK to copy NOW, or `None` when the
    /// step that owes it has not run yet — in which case the repeat is
    /// remembered and drawn when it does.
    pub fn repeat_sighted(&mut self, key: AckKey) -> Option<DrawnAck> {
        match self.sent.get(&key) {
            Some(ack) => Some(ack.clone()),
            None => {
                *self.owed.entry(key).or_insert(0) += 1;
                None
            }
        }
    }
}
