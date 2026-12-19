//! Where a leg's dialog stands for its media, off the datagrams that cross
//! the leg: the media ends at a BYE either way, or at a failure final to
//! the leg's initial INVITE (a CANCEL's 487 among them) that no new initial
//! INVITE of the leg follows. A failure final to a re-INVITE, inside a
//! dialog a 2xx confirmed, ends nothing (RFC 3261 §14.1); a CANCEL ends
//! nothing by itself, its INVITE may still be answered (§9.1). A failure
//! final is the initial INVITE's only where its CSeq is the latest initial
//! INVITE's: a repeat of an earlier refusal is not, and only an initial
//! INVITE of another CSeq than the refused one is new. Pure.

use sip_message::sniff;

/// What a datagram changed of the leg's dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    None,
    /// A BYE: the media ends for good.
    Ended,
    /// A failure final to the initial INVITE: the media ends unless a new
    /// initial INVITE follows.
    Refused,
    /// A new initial INVITE after a refusal: the media goes on.
    Asked,
}

/// A leg's dialog, as its media reads it.
#[derive(Debug, Clone, Default)]
pub struct Dialog {
    confirmed: bool,
    /// The CSeq number of the latest initial INVITE.
    initial: Option<u32>,
    refused: bool,
}

impl Dialog {
    /// `wire` crossed the leg.
    pub fn on(&mut self, wire: &[u8]) -> Change {
        if let Some(method) = sniff::req_method(wire) {
            return match method.as_str() {
                "BYE" => Change::Ended,
                "INVITE" if !self.confirmed => {
                    let cseq = sniff::cseq_number(wire);
                    if self.refused && cseq == self.initial {
                        return Change::None;
                    }
                    self.initial = cseq;
                    if std::mem::take(&mut self.refused) {
                        Change::Asked
                    } else {
                        Change::None
                    }
                }
                _ => Change::None,
            };
        }
        if sniff::cseq_method_token(wire).as_deref() != Some("INVITE") {
            return Change::None;
        }
        let Some(status) = sniff::resp_status(wire) else { return Change::None };
        if (200..300).contains(&status) {
            self.confirmed = true;
            self.refused = false;
            return Change::None;
        }
        let to_initial = self.initial.is_none() || sniff::cseq_number(wire) == self.initial;
        if status >= 300 && !self.confirmed && to_initial && !self.refused {
            self.refused = true;
            return Change::Refused;
        }
        Change::None
    }
}
