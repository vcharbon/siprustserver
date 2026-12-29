//! One named message lost: a fault model's loss of the first copy of one
//! message of a call on one leg, whichever way that message goes, every later
//! copy passing.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, PoisonError};

use sip_message::sniff::Identity;

/// A message of a call that may be lost by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named {
    Invite,
    Trying,
    /// A provisional above 100 requiring `100rel` (RFC 3262 §3).
    Reliable18x,
    Prack,
    PrackOk,
    /// The 2xx of an INVITE.
    Answer,
    /// The ACK of a 2xx.
    AnswerAck,
    /// The non-2xx final of an INVITE.
    Refusal,
    /// The ACK of a non-2xx final.
    RefusalAck,
    Cancel,
    Bye,
    Reinvite,
}

impl Named {
    pub const ALL: [Named; 12] = [
        Named::Invite,
        Named::Trying,
        Named::Reliable18x,
        Named::Prack,
        Named::PrackOk,
        Named::Answer,
        Named::AnswerAck,
        Named::Refusal,
        Named::RefusalAck,
        Named::Cancel,
        Named::Bye,
        Named::Reinvite,
    ];

    /// The message's name, one word.
    pub fn word(self) -> &'static str {
        match self {
            Named::Invite => "invite",
            Named::Trying => "100",
            Named::Reliable18x => "reliable-18x",
            Named::Prack => "prack",
            Named::PrackOk => "prack-200",
            Named::Answer => "2xx",
            Named::AnswerAck => "ack-2xx",
            Named::Refusal => "non-2xx",
            Named::RefusalAck => "ack-non-2xx",
            Named::Cancel => "cancel",
            Named::Bye => "bye",
            Named::Reinvite => "re-invite",
        }
    }

    /// Whether `id` names this message, `refused` saying whether the INVITE an
    /// ACK acknowledges drew a non-2xx final.
    fn names(self, id: &Identity<'_>, refused: bool) -> bool {
        let of = |method: &str| id.cseq_method == Some(method);
        let final_in = |method: &str, codes: std::ops::Range<u16>| {
            of(method) && id.status.is_some_and(|s| codes.contains(&s))
        };
        let request = |method: &str| id.method == Some(method);
        match self {
            Named::Invite => request("INVITE") && id.to_tag.is_none(),
            Named::Reinvite => request("INVITE") && id.to_tag.is_some(),
            Named::Trying => final_in("INVITE", 100..101),
            Named::Reliable18x => id.reliable && final_in("INVITE", 101..200),
            Named::Prack => request("PRACK"),
            Named::PrackOk => final_in("PRACK", 200..300),
            Named::Answer => final_in("INVITE", 200..300),
            Named::Refusal => final_in("INVITE", 300..700),
            Named::AnswerAck => request("ACK") && !refused,
            Named::RefusalAck => request("ACK") && refused,
            Named::Cancel => request("CANCEL"),
            Named::Bye => request("BYE"),
        }
    }
}

/// The loss of the first copy of `message` on one leg of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedLoss {
    pub message: Named,
    /// The callee leg it is lost on; `None`: the caller's.
    pub leg: Option<&'static str>,
}

/// The watch of one leg for the [`Named`] message it loses: told each
/// datagram of the leg, both ways and in the order they are sent.
#[derive(Debug)]
pub struct NamedLossWatch {
    message: Named,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    /// The INVITEs that drew a non-2xx final, by From tag and CSeq.
    refused: HashSet<u64>,
    lost: bool,
}

impl NamedLossWatch {
    pub fn new(message: Named) -> Self {
        Self { message, seen: Mutex::default() }
    }

    /// Whether the datagram of identity `id` is the one lost.
    pub fn takes(&self, id: &Identity<'_>) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.lost {
            return false;
        }
        let mut hasher = DefaultHasher::new();
        (id.from_tag, id.cseq).hash(&mut hasher);
        let invite = hasher.finish();
        if Named::Refusal.names(id, false) {
            seen.refused.insert(invite);
        }
        seen.lost = self.message.names(id, seen.refused.contains(&invite));
        seen.lost
    }
}

#[cfg(test)]
mod tests {
    use sip_message::sniff::identity;

    use super::*;

    /// A datagram of `start` line and CSeq `cseq`, `to` its To tag parameter
    /// and `extra` its further rows.
    fn datagram(start: &str, cseq: &str, to: &str, extra: &str) -> String {
        format!(
            "{start}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
             From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>{to}\r\n\
             CSeq: {cseq}\r\n{extra}\r\n"
        )
    }

    fn request(method: &str, cseq: u32, to: &str) -> String {
        datagram(
            &format!("{method} sip:bob@192.0.2.2 SIP/2.0"),
            &format!("{cseq} {method}"),
            to,
            "",
        )
    }

    fn response(status: u16, cseq: &str, extra: &str) -> String {
        datagram(&format!("SIP/2.0 {status} Text"), cseq, ";tag=b1", extra)
    }

    /// Of a call answered after a reliable ringing, re-INVITEd into a refusal
    /// and hung up, each message sent twice in a row, each name takes the
    /// first copy of its own message and no other datagram.
    #[test]
    fn a_name_takes_the_first_copy_of_its_message_alone() {
        const B1: &str = ";tag=b1";
        let call = [
            (Some(Named::Invite), request("INVITE", 1, "")),
            (Some(Named::Trying), response(100, "1 INVITE", "")),
            (None, response(180, "1 INVITE", "")),
            (Some(Named::Reliable18x), response(183, "1 INVITE", "Require: 100rel\r\nRSeq: 1\r\n")),
            (Some(Named::Prack), request("PRACK", 2, B1)),
            (Some(Named::PrackOk), response(200, "2 PRACK", "")),
            (Some(Named::Cancel), request("CANCEL", 1, "")),
            (None, response(200, "1 CANCEL", "")),
            (Some(Named::Answer), response(200, "1 INVITE", "")),
            (Some(Named::AnswerAck), request("ACK", 1, B1)),
            (Some(Named::Reinvite), request("INVITE", 3, B1)),
            (Some(Named::Refusal), response(488, "3 INVITE", "")),
            (Some(Named::RefusalAck), request("ACK", 3, B1)),
            (Some(Named::Bye), request("BYE", 4, B1)),
            (None, response(200, "4 BYE", "")),
        ];
        for message in Named::ALL {
            let watch = NamedLossWatch::new(message);
            let taken: Vec<_> = call
                .iter()
                .flat_map(|(name, raw)| [(name, raw, "first"), (name, raw, "second")])
                .filter(|(_, raw, _)| watch.takes(&identity(raw.as_bytes())))
                .map(|(name, _, copy)| (*name, copy))
                .collect();
            assert_eq!(taken, [(Some(message), "first")], "{}", message.word());
        }
    }
}
