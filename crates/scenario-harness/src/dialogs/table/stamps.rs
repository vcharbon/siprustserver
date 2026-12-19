//! The places a dialog table stamps on a dialog where its lane's provider
//! keeps no record to search them in ([`LossVantage::stamp`], a load call's
//! loss-fact store): the UA's own BYE as it left, the peer's where its copy
//! the UA took arrived, the BYE end that followed, the non-2xx final that
//! ended the dialog where it left or arrived, and each raise of the
//! remote CSeq where the request that raised it arrived. Boxed apart, made on
//! the first place stamped, so a dialog on a lane that stamps nothing holds
//! an empty pointer only.
//!
//! [`LossVantage::stamp`]: crate::dialogs::LossVantage::stamp

use sip_message::SipResponse;

use crate::held::HeldBytes;
use crate::rfc_timers::T1;

/// A BYE the table stamped: its CSeq, its top-Via branch, and its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::dialogs) struct StampedBye {
    pub(in crate::dialogs) cseq: u32,
    pub(in crate::dialogs) branch: Option<String>,
    pub(in crate::dialogs) at: u64,
}

/// The non-2xx final to the initial INVITE that ended a dialog, as the table
/// stamped it: its status, top-Via branch and To tag (one fork's, ending
/// every early dialog of the INVITE, RFC 3261 §12.3), and its place, where
/// the UA's own left or the peer's arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::dialogs) struct StampedFinal {
    pub(in crate::dialogs) status: u16,
    pub(in crate::dialogs) branch: Option<String>,
    pub(in crate::dialogs) to_tag: Option<String>,
    pub(in crate::dialogs) at: u64,
}

impl StampedFinal {
    /// The stamp of `response`, a final to the initial INVITE, at the lane's
    /// place `at`: `None` for a 1xx or a 2xx, or where the lane stamps
    /// nothing.
    pub(super) fn of(response: &SipResponse, at: Option<u64>) -> Option<StampedFinal> {
        let at = at.filter(|_| response.status() >= 300)?;
        Some(StampedFinal {
            status: response.status(),
            branch: response.top_via().branch().map(str::to_string),
            to_tag: super::tag_of(response.to().tag()),
            at,
        })
    }
}

/// What ended a dialog, as the table stamped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::dialogs) enum StampedEnd {
    Bye(StampedBye),
    Final(StampedFinal),
}

/// One dialog's stamped places, each in its lane's order.
#[derive(Debug, Clone, Default)]
pub(super) struct Stamps {
    /// The last BYE the UA sent on the dialog, at its place as it left.
    sent_bye: Option<StampedBye>,
    /// The last BYE the UA took on the dialog, at its copy's arrival.
    taken_bye: Option<StampedBye>,
    /// The BYE or the final that ended the dialog, the first of them.
    end: Option<StampedEnd>,
    /// Each raise of the remote CSeq within the last 64·T1: the CSeq, the
    /// place the request that raised it arrived at, and when, on the table's
    /// clock (µs).
    raised: Vec<(u32, u64, u64)>,
    /// The highest CSeq of a raise older than 64·T1, gone from `raised`.
    expired: Option<u32>,
}

/// RFC 3261 64·T1 (Timer B, Timer F), in µs: how long a client transaction
/// re-sends its request at most.
const TXN_LIFETIME_US: u64 = T1.as_micros() as u64 * 64;

impl Stamps {
    /// The stamps `slot` holds, made on the first place stamped, with `stamp`
    /// itself; `None` where the lane stamps nothing.
    pub(super) fn at(
        slot: &mut Option<Box<Stamps>>,
        stamp: Option<u64>,
    ) -> Option<(&mut Stamps, u64)> {
        let at = stamp?;
        Some((slot.get_or_insert_with(Box::default), at))
    }

    /// The UA sent the BYE numbered `cseq` on `branch` at `at`.
    pub(super) fn bye_sent(&mut self, cseq: u32, branch: Option<String>, at: u64) {
        self.sent_bye = Some(StampedBye { cseq, branch, at });
    }

    /// The UA took the peer's BYE numbered `cseq` on `branch`, its copy
    /// arrived at `at`.
    pub(super) fn bye_taken(&mut self, cseq: u32, branch: Option<String>, at: u64) {
        self.taken_bye = Some(StampedBye { cseq, branch, at });
    }

    /// The BYE numbered `cseq`, the peer's when `by_peer`, ended the dialog.
    pub(super) fn bye_ended(&mut self, cseq: u32, by_peer: bool) {
        let bye = if by_peer { &self.taken_bye } else { &self.sent_bye };
        self.end = bye.as_ref().filter(|b| b.cseq == cseq).cloned().map(StampedEnd::Bye);
    }

    /// The non-2xx final `ended` ended the early dialog.
    pub(super) fn final_ended(&mut self, ended: StampedFinal) {
        self.end.get_or_insert(StampedEnd::Final(ended));
    }

    /// The BYE or the final that ended the dialog, as the table stamped it.
    pub(super) fn end(&self) -> Option<&StampedEnd> {
        self.end.as_ref()
    }

    /// The remote CSeq rose to `cseq` at `now_us`, by a request arrived at
    /// `at`; the raises older than 64·T1 go.
    pub(super) fn raised(&mut self, cseq: u32, at: u64, now_us: u64) {
        let old = self.raised.iter().take_while(|r| r.2 + TXN_LIFETIME_US < now_us).count();
        if let Some(&(last, _, _)) = self.raised[..old].last() {
            self.expired = Some(last);
        }
        self.raised.drain(..old);
        self.raised.push((cseq, at, now_us));
    }

    /// The place the first request numbered above `cseq` arrived at; `None`
    /// where it arrived more than 64·T1 ago: the request numbered `cseq` was
    /// first sent before it, so no re-send of it comes now (RFC 3261
    /// §17.1.2.2).
    pub(super) fn first_above(&self, cseq: u32) -> Option<u64> {
        if self.expired.is_some_and(|n| n > cseq) {
            return None;
        }
        self.raised.iter().find(|(n, _, _)| *n > cseq).map(|(_, at, _)| *at)
    }
}

impl HeldBytes for Stamps {
    fn held_bytes(&self) -> usize {
        let Stamps { sent_bye, taken_bye, end, raised, expired: _ } = self;
        let text = |t: &Option<String>| t.as_ref().map_or(0, HeldBytes::held_bytes);
        let bye = |b: &Option<StampedBye>| b.as_ref().map_or(0, |b| text(&b.branch));
        let end = match end {
            Some(StampedEnd::Bye(b)) => text(&b.branch),
            Some(StampedEnd::Final(f)) => text(&f.branch) + text(&f.to_tag),
            None => 0,
        };
        bye(sent_bye) + bye(taken_bye) + end + raised.held_bytes()
    }
}
