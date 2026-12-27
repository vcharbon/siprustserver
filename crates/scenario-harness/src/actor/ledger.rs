//! The **acknowledgement ledger** — the spine of the settle barrier
//! ([`super::settle`]). A call is reported OK only once every in-dialog request
//! is acknowledged; the ledger is the record of which acknowledgements are
//! still outstanding.
//!
//! # Two kinds of obligation
//!
//! - **A sent request awaiting its final** (our NOTIFY awaiting its 200, our
//!   BYE awaiting its 200, our re-INVITE awaiting its 2xx, our REFER awaiting
//!   its 202) — an [`ObligationKey`] opens when we send and closes when the
//!   matching final is observed.
//! - **An offer we answered awaiting its ACK** (a re-INVITE/UPDATE we 200'd) —
//!   opens on the answer, closes on the ACK.
//!
//! Plus a per-**dialog** CSeq **gap detector** ([`InDialogCseq`]): a dropped
//! request the peer never saw leaves a hole in the dialog's received-CSeq
//! stream (this is endurance failure #2 — a dropped REFER-progress NOTIFY). The
//! stream is tracked against **all in-dialog CSeqs on the dialog**, never a
//! NOTIFY-only stream: BYE and keepalive-OPTIONS share the dialog CSeq space
//! (RFC 3261 §12.2.1.1), so a NOTIFY-only `seen == 1..=high_water` would report
//! phantom holes for every non-NOTIFY request.
//!
//! # Why it is a grow-only (monotone, commutative) fold
//!
//! Reconciliation of observations from N concurrent reactors must be
//! **order-independent** — the same set of facts folded in any order must yield
//! the same verdict (the `(p,b)`-causal, never time-based, discipline the HA
//! work pins). A naive `open`-then-`remove` map is NOT commutative: a close
//! that arrives before its open would find nothing to remove, then the open
//! would insert and never clear. So obligations are two **grow-only** sets —
//! `opened` and `closed` — and an obligation is satisfied iff its key is in
//! both. Applying `(open, close)` in either order ends in the same state. The
//! CSeq streams are grow-only `BTreeSet`s for the same reason (set insertion
//! commutes). Fold-order determinism then holds by construction.

use std::collections::{HashMap, HashSet};

use tokio::time::Instant;

pub use super::cseq_stream::CseqStreamKey;
use super::cseq_stream::InDialogCseq;

/// What class of in-dialog acknowledgement an obligation waits on — bounded so
/// the describe/settle strings stay low-cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationKind {
    /// A re-INVITE we sent, awaiting its 2xx (OR one we answered, awaiting the ACK).
    ReInvite,
    /// A NOTIFY we sent, awaiting its 200.
    Notify,
    /// A BYE we sent, awaiting its 200.
    Bye,
    /// A BYE we sent to tear down a LOSING fork after ACKing its late 2xx
    /// (RFC 3261 §13.2.2.4 — C1/E3 forking), awaiting its 200. Distinct from
    /// [`Bye`](Self::Bye) so its 200 does NOT terminate the leg (the winning
    /// dialog lives on), and because the fork's BYE may share the main BYE's
    /// CSeq number (each fork's CSeq space is independent, §12.2.1.1) — the
    /// kind is the disambiguator. Dispatched by To-tag comparison in the
    /// caller's reactor, so it is NOT in [`from_cseq_method`](Self::from_cseq_method).
    ForkBye,
    /// A REFER we sent, awaiting its 202.
    Refer,
    /// A PRACK we sent, awaiting its 200.
    Prack,
    /// An UPDATE we sent, awaiting its 200.
    Update,
    /// A plain in-dialog request we sent (INFO/MESSAGE) carrying an optional
    /// body, awaiting its 2xx. Unlike re-INVITE/UPDATE it opens NO sub-flow and
    /// takes NO ACK — its 2xx **alone** closes it — but it rides the same ledger
    /// so a dropped request (or its 2xx) holds the settle barrier open until
    /// re-emitted: the loss-soak contract every in-dialog request gets (a lost
    /// NOTIFY, a lost realign ACK). That is the whole reason to route it through
    /// the ledger rather than fire-and-forget. `INFO` today (an MRF media leg's
    /// MSCML `INFO(EOF)`), an OPTIONS keepalive ping, `MESSAGE` next — see
    /// [`from_cseq_method`](Self::from_cseq_method).
    InDialog,
    /// A non-2xx final we sent to an initial INVITE (a reject, or the 487 to a
    /// CANCELled ring), awaiting its hop-ACK (§17.2.1). Closed by the
    /// transaction layer's ACK sighting, not by a response — so it is NOT in
    /// [`from_cseq_method`](Self::from_cseq_method). Keeps the settle barrier
    /// (and thus the per-call recording window) open until a lost hop-ACK is
    /// recovered by the Timer-G final retransmit + the SUT's §17.1.1.2 re-ACK
    /// — the UA-outlives-the-call contract for an abandoned reject leg.
    RejectFinal,
    /// A CANCEL we sent, awaiting its final (RFC 3261 §9.1).
    Cancel,
    /// A PRACK we took whose 200 we hold, until we send it; keyed by the
    /// hold's ordinal, as forks' PRACKs may share a CSeq number.
    HeldPrack200,
    /// A renegotiation we took whose final we hold, until we send it; keyed
    /// by the hold's ordinal.
    HeldAnswer,
    /// A side act we owe ([`super::SideActs`]): a stray until the final its
    /// receiver owes, a late copy until it is judged, a re-attempt until its
    /// final or its BYE's 200; keyed by the act's ordinal. Not on the dialog:
    /// its answer never matches a dialog request's.
    SideAct,
    /// A new call a re-attempt opened that we took, until its end
    /// ([`super::NewCall`]).
    NewCall,
}

impl ObligationKind {
    /// The stable label used in the open-obligation description.
    pub fn label(&self) -> &'static str {
        match self {
            ObligationKind::ReInvite => "re-INVITE",
            ObligationKind::Notify => "NOTIFY",
            ObligationKind::Bye => "BYE",
            ObligationKind::ForkBye => "fork-BYE",
            ObligationKind::Refer => "REFER",
            ObligationKind::Prack => "PRACK",
            ObligationKind::Update => "UPDATE",
            ObligationKind::InDialog => "in-dialog",
            ObligationKind::RejectFinal => "reject-final",
            ObligationKind::Cancel => "CANCEL",
            ObligationKind::HeldPrack200 => "held PRACK 200",
            ObligationKind::HeldAnswer => "held final",
            ObligationKind::SideAct => "side act",
            ObligationKind::NewCall => "new call",
        }
    }

    /// Map a CSeq method name (as it appears on the wire) to the obligation kind
    /// its final response closes — the key by which a response is matched back
    /// to the request that opened the obligation. `None` for a method that
    /// opens no ledger obligation (e.g. the dialog-creating INVITE, ACK).
    pub fn from_cseq_method(method: &str) -> Option<Self> {
        match method {
            "NOTIFY" => Some(ObligationKind::Notify),
            "BYE" => Some(ObligationKind::Bye),
            "REFER" => Some(ObligationKind::Refer),
            "PRACK" => Some(ObligationKind::Prack),
            "UPDATE" => Some(ObligationKind::Update),
            // A plain body-carrying in-dialog request whose 2xx alone completes
            // it (no ACK, no sub-flow) — the generic origination behind
            // [`super::goals::GoalStep::InDialog`].
            "INFO" | "MESSAGE" | "OPTIONS" => Some(ObligationKind::InDialog),
            "CANCEL" => Some(ObligationKind::Cancel),
            // A re-INVITE's 2xx is matched by the ReInvite kind; the initial
            // INVITE creates the dialog and opens no obligation (its CSeq seeds
            // the gap detector instead).
            "INVITE" => Some(ObligationKind::ReInvite),
            _ => None,
        }
    }

    /// Whether an obligation of this kind rides a dialog's CSeq space: a
    /// request sent on a dialog awaiting its final, or an INVITE answered on
    /// one awaiting its ACK.
    pub fn rides_dialog(&self) -> bool {
        matches!(
            self,
            ObligationKind::ReInvite
                | ObligationKind::Notify
                | ObligationKind::Bye
                | ObligationKind::Refer
                | ObligationKind::Prack
                | ObligationKind::Update
                | ObligationKind::InDialog
        )
    }
}

/// Identifies one outstanding acknowledgement: the leg that owns it, its kind,
/// the CSeq number of the request and, for a kind that
/// [rides a dialog](ObligationKind::rides_dialog), that dialog: each dialog
/// numbers its requests on its own (RFC 3261 §12.1.2), so two forks' early
/// dialogs, or an early dialog and the one the answer confirmed, may each
/// carry one CSeq. Bounded-cardinality (`leg` is a `&'static str` role, `kind`
/// an enum, `cseq` a number, `dialog` a digest of a To tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObligationKey {
    pub leg: &'static str,
    pub kind: ObligationKind,
    pub cseq: u32,
    pub dialog: u64,
}

impl ObligationKey {
    /// The key of an obligation on no dialog; a kind that
    /// [rides a dialog](ObligationKind::rides_dialog) takes [`Self::on_dialog`].
    pub fn new(leg: &'static str, kind: ObligationKind, cseq: u32) -> Self {
        debug_assert!(!kind.rides_dialog(), "a {} obligation is keyed on its dialog", kind.label());
        Self { leg, kind, cseq, dialog: 0 }
    }

    /// The key of an obligation of `leg` on the dialog `to_tag` names: the To
    /// tag of the message that closes it, which the message opening it
    /// carries too (a request's final echoes its To, §8.2.6.2; an ACK carries
    /// the 2xx's). Only a kind that [rides a dialog](ObligationKind::rides_dialog)
    /// keeps the dialog in its key.
    pub fn on_dialog(leg: &'static str, kind: ObligationKind, cseq: u32, to_tag: &str) -> Self {
        use std::hash::{Hash, Hasher};
        let dialog = if kind.rides_dialog() {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            to_tag.hash(&mut h);
            h.finish()
        } else {
            0
        };
        Self { leg, kind, cseq, dialog }
    }
}

/// Bookkeeping for one opened obligation (the metadata used only for the
/// `describe_open` diagnostic; the key alone drives the verdict).
#[derive(Debug, Clone)]
struct Obligation {
    /// When the obligation opened — a `tokio::time::Instant` so it rides the
    /// paused clock (a `std::time::Instant` would freeze under `start_paused`).
    #[allow(dead_code)]
    opened_at: Instant,
    detail: String,
}

/// The acknowledgement ledger — grow-only, so the fold is order-independent
/// (see the module doc). Every in-dialog acknowledgement the settle barrier
/// waits on lives here.
#[derive(Default)]
pub struct ObligationLedger {
    /// Every obligation ever opened (grow-only).
    opened: HashMap<ObligationKey, Obligation>,
    /// Every obligation ever closed (grow-only). An obligation is satisfied iff
    /// its key is in BOTH `opened` and `closed`.
    closed: HashSet<ObligationKey>,
    /// One CSeq stream per remote CSeq space a leg observes ([`CseqStreamKey`]):
    /// each dialog end, and each forked dialog on one Call-ID, numbers its
    /// requests independently (RFC 3261 §12.2.1.1, §12.1.2), and two
    /// interleaved sequences in one stream would report a phantom gap or mask
    /// a real one. All of one sender's methods (BYE, OPTIONS, NOTIFY, …) land
    /// in its one stream, the §12.2.1.1 completeness detector.
    dialogs: HashMap<CseqStreamKey, InDialogCseq>,
}

impl ObligationLedger {
    /// Open an obligation (idempotent: re-opening the same key keeps the first
    /// `opened_at`). `detail` is a human string for `describe_open`.
    pub fn open(&mut self, key: ObligationKey, opened_at: Instant, detail: impl Into<String>) {
        self.opened.entry(key).or_insert_with(|| Obligation { opened_at, detail: detail.into() });
    }

    /// Close an obligation (idempotent, and commutes with `open`: a close whose
    /// open has not been folded yet still lands — `is_closed` reconciles the two
    /// grow-only sets).
    pub fn close(&mut self, key: ObligationKey) {
        self.closed.insert(key);
    }

    /// Discharge every still-open in-dialog acknowledgement obligation this leg
    /// holds because its DIALOG is being torn down (a BYE, §15): once the dialog
    /// ends, a pending ACK / 200 for one of its in-dialog transactions can never
    /// arrive — the far end's transaction dies with the call — so the settle
    /// barrier must not hold the verdict its full 32 s ceiling for it. Skips
    /// [`RejectFinal`](ObligationKind::RejectFinal), the ONE obligation with
    /// UA-outlives-the-call recovery semantics (its leg is abandoned by a REROUTE,
    /// never a BYE, and its lost hop-ACK is still recoverable via the peer's
    /// Timer-G retransmit + the SUT re-ACK — see the kind's doc), and
    /// [`ForkBye`](ObligationKind::ForkBye): a losing FORK's teardown rides its
    /// own dialog, independent of the main dialog being torn down here — its
    /// 200 can still arrive (and a lost fork BYE is Timer-E-recoverable), so
    /// settle must keep holding for it — and [`Cancel`](ObligationKind::Cancel):
    /// a CANCEL is hop-by-hop, answered by the server whatever becomes of the
    /// dialog (§9.2) — and [`HeldPrack200`](ObligationKind::HeldPrack200): our
    /// own answer, owed whatever becomes of the dialog — and
    /// [`SideAct`](ObligationKind::SideAct) and
    /// [`NewCall`](ObligationKind::NewCall): on no dialog at all. The CSeq gap
    /// detector is deliberately untouched: a genuinely-lost fire-and-forget
    /// in-dialog request (a dropped NOTIFY the SUT never retransmits) is a REAL
    /// hole the terminal state does not fill.
    pub fn discharge_leg(&mut self, leg: &'static str) {
        let preserved = |k: &ObligationKind| {
            matches!(
                k,
                ObligationKind::RejectFinal
                    | ObligationKind::ForkBye
                    | ObligationKind::Cancel
                    | ObligationKind::HeldPrack200
                    | ObligationKind::HeldAnswer
                    | ObligationKind::SideAct
                    | ObligationKind::NewCall
            )
        };
        let stranded: Vec<ObligationKey> = self
            .opened
            .keys()
            .filter(|k| k.leg == leg && !preserved(&k.kind) && !self.closed.contains(k))
            .copied()
            .collect();
        for key in stranded {
            self.closed.insert(key);
        }
    }

    /// Whether `leg` awaits the final of a request it sent on its dialog, in
    /// that dialog's CSeq space: a request it sends now would go out beside
    /// it, and a network holding the earlier one lets the later overtake it
    /// (RFC 3261 §12.2.2).
    pub fn awaits_own_final(&self, leg: &'static str) -> bool {
        self.opened
            .keys()
            .any(|k| k.leg == leg && k.kind.rides_dialog() && !self.closed.contains(k))
    }

    /// Whether `leg`'s own BYE awaits its final.
    pub fn hanging_up(&self, leg: &'static str) -> bool {
        let open = |k: &&ObligationKey| !self.closed.contains(*k);
        self.opened.keys().filter(open).any(|k| k.leg == leg && k.kind == ObligationKind::Bye)
    }

    /// Record a received request's CSeq on the stream `key` names: the
    /// dialog-creating INVITE's (the baseline, so the first in-dialog request
    /// is not a hole above an empty stream) or any in-dialog method's (BYE,
    /// NOTIFY, OPTIONS, re-INVITE, …). Creates the stream if unseen;
    /// idempotent (the stream is a grow-only set).
    pub fn record_in_dialog(&mut self, key: CseqStreamKey, cseq: u32) {
        self.dialogs.entry(key).or_default().record(cseq);
    }

    /// The verdict predicate: every opened obligation is closed AND every dialog
    /// CSeq stream is gap-free. Order-independent by construction.
    pub fn is_closed(&self) -> bool {
        self.opened.keys().all(|k| self.closed.contains(k))
            && self.dialogs.values().all(InDialogCseq::is_contiguous)
    }

    /// Human descriptions of everything still open — each names the leg and the
    /// CSeq, never free-form text with a Call-ID (bounded cardinality for the
    /// settle FAIL diagnostic). Empty iff [`is_closed`](Self::is_closed).
    pub fn describe_open(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (key, ob) in &self.opened {
            if !self.closed.contains(key) {
                out.push(format!(
                    "{}:{} cseq={} ({}, unacked)",
                    key.leg,
                    key.kind.label(),
                    key.cseq,
                    ob.detail,
                ));
            }
        }
        for (key, stream) in &self.dialogs {
            let holes = stream.holes();
            for hole in holes.listed {
                out.push(format!("{}:in-dialog cseq={hole} (gap — never observed)", key.leg));
            }
            if holes.unlisted > 0 {
                out.push(format!(
                    "{}:in-dialog {} more cseq gaps (never observed)",
                    key.leg, holes.unlisted
                ));
            }
        }
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    fn stream(call_id: &str, leg: &'static str, sender_tag: &str) -> CseqStreamKey {
        CseqStreamKey { call_id: call_id.into(), leg, sender_tag: sender_tag.into() }
    }

    /// Two forked early dialogs on one Call-ID, seen by the same leg, each
    /// number their requests in their own CSeq space (RFC 3261 §12.1.2,
    /// §8.1.1.5): one starting at 1, the other at a large base. Each stream
    /// is contiguous on its own, so the ledger settles with nothing to report.
    #[test]
    fn forked_dialogs_on_one_call_id_keep_independent_cseq_spaces() {
        let mut led = ObligationLedger::default();
        for cseq in [1, 2, 3] {
            led.record_in_dialog(stream("call-fork", "alice", "fork-a"), cseq);
        }
        for cseq in [1_000_000, 1_000_001] {
            led.record_in_dialog(stream("call-fork", "alice", "fork-b"), cseq);
        }
        assert!(led.is_closed(), "each fork's CSeq space is contiguous on its own");
        assert_eq!(led.describe_open().len(), 0, "no gap is reported across forks");
    }

    /// Forks numbering from 1 and from a 10-digit base (§8.1.1.5) on one
    /// Call-ID settle in bounded time and memory, nothing to report.
    #[test]
    fn forks_with_a_ten_digit_cseq_base_settle() {
        let mut led = ObligationLedger::default();
        for cseq in [1, 2, 3] {
            led.record_in_dialog(stream("call-fork", "alice", "fork-a"), cseq);
        }
        for cseq in [1_684_995_485, 1_684_995_486] {
            led.record_in_dialog(stream("call-fork", "alice", "fork-b"), cseq);
        }
        assert!(led.is_closed());
        assert_eq!(led.describe_open(), Vec::<String>::new());
    }

    /// A request lost on one fork is a hole in that fork's stream: a sibling
    /// fork's request with the missing number does not fill it.
    #[test]
    fn a_gap_on_one_fork_is_not_filled_by_its_sibling() {
        let mut led = ObligationLedger::default();
        for cseq in [1, 3] {
            led.record_in_dialog(stream("call-fork", "alice", "fork-a"), cseq);
        }
        for cseq in [1, 2] {
            led.record_in_dialog(stream("call-fork", "alice", "fork-b"), cseq);
        }
        assert!(!led.is_closed(), "fork-a's cseq 2 was never observed");
        assert_eq!(led.describe_open(), vec!["alice:in-dialog cseq=2 (gap — never observed)"]);
    }

    /// A wide gap in one stream is described in a bounded number of lines:
    /// the first missing numbers, then one line counting the rest.
    #[test]
    fn a_wide_gap_is_described_in_bounded_lines() {
        let mut led = ObligationLedger::default();
        led.record_in_dialog(stream("call-wide", "bob", "t"), 2);
        led.record_in_dialog(stream("call-wide", "bob", "t"), 1_000_002);
        assert!(!led.is_closed());
        let open = led.describe_open();
        assert_eq!(open.len(), 17, "{:?}", &open[..open.len().min(20)]);
        assert!(open.iter().any(|s| s == "bob:in-dialog cseq=3 (gap — never observed)"));
        assert!(open.iter().any(|s| s.contains("999983 more")), "{open:?}");
    }

    #[test]
    fn open_then_close_is_closed() {
        let mut led = ObligationLedger::default();
        let k = ObligationKey::on_dialog("bob", ObligationKind::Notify, 3, "t");
        assert!(led.is_closed(), "empty ledger is vacuously closed");
        led.open(k, t0(), "Trying");
        assert!(!led.is_closed(), "an unacked obligation keeps it open");
        led.close(k);
        assert!(led.is_closed(), "closing the obligation satisfies the ledger");
    }

    /// A CANCEL's transaction is the server's to answer whatever becomes of
    /// the dialog (RFC 3261 §9.2): the caller's BYE does not make its final moot.
    #[test]
    fn a_dialog_teardown_does_not_discharge_a_pending_cancel() {
        let mut led = ObligationLedger::default();
        let k = ObligationKey::new("alice", ObligationKind::Cancel, 1);
        led.open(k, t0(), "CANCEL awaiting its final");
        led.discharge_leg("alice");
        assert!(!led.is_closed(), "the CANCEL still awaits its final");
        led.close(k);
        assert!(led.is_closed());
    }

    #[test]
    fn a_leg_awaits_its_own_final_until_it_lands() {
        let mut led = ObligationLedger::default();
        let ping = ObligationKey::on_dialog("alice", ObligationKind::InDialog, 2, "t");
        led.open(ping, t0(), "OPTIONS awaiting 2xx");
        led.open(ObligationKey::new("bob", ObligationKind::RejectFinal, 1), t0(), "486");
        led.open(ObligationKey::new("bob", ObligationKind::Cancel, 1), t0(), "CANCEL");
        assert!(led.awaits_own_final("alice"));
        assert!(!led.awaits_own_final("bob"), "a hop-ACK or a CANCEL rides no dialog CSeq");
        led.close(ping);
        assert!(!led.awaits_own_final("alice"));
    }

    /// An early dialog's request and one on the dialog the answer confirmed
    /// may carry one CSeq (RFC 3261 §12.1.2): closing the first leaves the
    /// second awaited.
    #[test]
    fn one_cseq_on_two_dialogs_is_two_obligations() {
        let mut led = ObligationLedger::default();
        let early = ObligationKey::on_dialog("alice", ObligationKind::InDialog, 1002, "fork-a");
        let confirmed = ObligationKey::on_dialog("alice", ObligationKind::InDialog, 1002, "won");
        led.open(early, t0(), "INFO awaiting 2xx");
        led.close(early);
        led.open(confirmed, t0(), "OPTIONS awaiting 2xx");
        assert!(led.awaits_own_final("alice"), "the confirmed dialog's request is still open");
        led.close(confirmed);
        assert!(!led.awaits_own_final("alice"));
    }

    #[test]
    fn close_before_open_still_reconciles() {
        // The commutativity guarantee: a close folded before its open must land.
        let mut led = ObligationLedger::default();
        let k = ObligationKey::on_dialog("bob", ObligationKind::Notify, 3, "t");
        led.close(k);
        led.open(k, t0(), "Trying");
        assert!(led.is_closed(), "grow-only sets reconcile regardless of order");
    }

    #[test]
    fn real_gap_keeps_ledger_open() {
        // A dropped NOTIFY: cseq 1 and 3 seen, 2 never was.
        let mut led = ObligationLedger::default();
        led.record_in_dialog(stream("call-abc", "bob", "t"), 1);
        led.record_in_dialog(stream("call-abc", "bob", "t"), 3);
        assert!(!led.is_closed(), "a hole at cseq 2 leaves the ledger open");
        let open = led.describe_open();
        assert_eq!(open.len(), 1);
        assert!(open[0].contains("bob"), "describe_open names the leg: {open:?}");
        assert!(open[0].contains("cseq=2"), "describe_open names the missing cseq: {open:?}");
    }

    #[test]
    fn non_notify_request_fills_the_hole() {
        // The §12.2.1.1 fix: a BYE sharing the dialog CSeq space closes a hole a
        // NOTIFY-only detector would report forever.
        let mut led = ObligationLedger::default();
        led.record_in_dialog(stream("call-abc", "bob", "t"), 1);
        led.record_in_dialog(stream("call-abc", "bob", "t"), 3); // hole at 2
        assert!(!led.is_closed());
        led.record_in_dialog(stream("call-abc", "bob", "t"), 2); // e.g. a BYE / OPTIONS
        assert!(led.is_closed(), "any in-dialog method filling cseq 2 closes the gap");
    }

    #[test]
    fn two_ends_keep_independent_cseq_spaces() {
        // A SUT-less two-actor dialog where BOTH ends originate in-dialog
        // requests on the SAME Call-ID. Each end runs its OWN local CSeq space
        // (RFC 3261 §12.2.1.1) — two independent monotone sequences that share
        // only the Call-ID. alice seeds at 1 (the dialog-creating INVITE) and
        // sends an INFO at 2; bob originates its first in-dialog request in
        // *bob's* space (here 20 — bob's local sequence, unrelated to alice's).
        // Folding both directions into one Call-ID-keyed stream yields {1,2,20}
        // and a PHANTOM gap at 3..19. Keyed by (Call-ID, observing-leg) each
        // end's stream is contiguous on its own, so the ledger settles.
        let mut led = ObligationLedger::default();
        led.record_in_dialog(stream("call-shared", "alice", "t"), 1);
        led.record_in_dialog(stream("call-shared", "alice", "t"), 2);
        led.record_in_dialog(stream("call-shared", "bob", "t"), 20);
        assert!(
            led.is_closed(),
            "each end's CSeq space is contiguous independently — no phantom gap: {:?}",
            led.describe_open()
        );
    }

    #[test]
    fn baseline_is_not_a_phantom_hole() {
        // Seeding with the INVITE cseq (1) then a BYE at cseq 2 must be
        // contiguous — the toy-call shape (no NOTIFYs).
        let mut led = ObligationLedger::default();
        led.record_in_dialog(stream("call-xyz", "bob", "t"), 1);
        led.record_in_dialog(stream("call-xyz", "bob", "t"), 2);
        assert!(led.is_closed(), "1 then 2 is contiguous — no phantom hole at the baseline");
    }

    #[test]
    fn info_and_message_map_to_in_dialog() {
        // The generic in-dialog origination (INFO/MESSAGE) is closed by its 2xx,
        // matched back through the same CSeq-method mapping every sent request
        // uses — no ACK, no sub-flow.
        assert_eq!(ObligationKind::from_cseq_method("INFO"), Some(ObligationKind::InDialog));
        assert_eq!(ObligationKind::from_cseq_method("MESSAGE"), Some(ObligationKind::InDialog));
        assert_eq!(ObligationKind::InDialog.label(), "in-dialog");
    }

    #[test]
    fn in_dialog_obligation_holds_settle_until_its_2xx() {
        // A sent INFO opens an InDialog obligation; only its 2xx closes it — the
        // loss-soak contract (a dropped INFO/2xx keeps the ledger open).
        let mut led = ObligationLedger::default();
        let k = ObligationKey::on_dialog("bob", ObligationKind::InDialog, 2, "t");
        led.open(k, t0(), "INFO awaiting 2xx");
        assert!(!led.is_closed(), "the unacked INFO keeps the ledger open");
        assert!(led.describe_open().iter().any(|s| s.contains("bob:in-dialog cseq=2")));
        led.close(k);
        assert!(led.is_closed(), "the INFO's 2xx closes it");
    }

    #[test]
    fn describe_open_lists_both_obligations_and_gaps() {
        let mut led = ObligationLedger::default();
        led.open(ObligationKey::on_dialog("alice", ObligationKind::Bye, 2, "t"), t0(), "hangup");
        led.record_in_dialog(stream("call-1", "bob", "t"), 1);
        led.record_in_dialog(stream("call-1", "bob", "t"), 4); // holes 2,3
        let open = led.describe_open();
        assert!(open.iter().any(|s| s.contains("alice:BYE cseq=2")), "{open:?}");
        assert!(open.iter().any(|s| s.contains("bob:in-dialog cseq=2")), "{open:?}");
        assert!(open.iter().any(|s| s.contains("bob:in-dialog cseq=3")), "{open:?}");
    }
}
