//! The transparency oracle (ADR-0013): a failover injected at a safe-point must
//! leave **no visible external behavior**. We assert that two ways:
//!
//! 1. **Differential** — the same scenario is run clean (baseline) and with the
//!    failover injected (variant); the [`Observation`] each UA logically observed
//!    must be byte-identical. Because the capture records dialog identifiers
//!    (From/To tag + CSeq) per message, a takeover that re-mints the b-leg tag or
//!    breaks CSeq progression fails the compare even if the method/status order
//!    looks right. This is the strict check the author asked for.
//! 2. **Universal teardown sweep** — every scenario drives the call to full
//!    termination, then a [`TeardownSweep`] a few simulated seconds later asserts
//!    no held context on either node, a CDR was written, and the limiter drained.
//!
//! The captures are built *inline* as the scenario drives (each `expect`/`receive`
//! appends a token), so a datagram the scenario never pulls is not in the trace —
//! the comparison is of logical observations, not raw wire.
//!
//! **The retransmission fold (ADR-0032 X3, X5).** A rung of a retransmission
//! ladder is THE datagram it repeats, byte for byte — so a datagram byte-identical
//! to the one a UA observed last from the same emitter is a rung, and folds into
//! the token that datagram already produced. How many rungs a window held open
//! collects (the failover injection advances the clock, the clean baseline does
//! not) therefore never shows in the compare, while a "repeat" that differs by a
//! byte — a takeover node re-composing a 2xx instead of re-sending it — is a
//! token of its own and fails the cell. The fold is the oracle asserting X3, not
//! tolerating retransmission.
//!
//! **The keepalive fold.** The B2BUA's own keepalive OPTIONS a UA answers are
//! recorded apart ([`Observation::keepalive`]) and read as the sweep's uncut
//! comparison reads them ([`crate::keepalive_shift`]): their number bounded,
//! their timing free, their CSeqs not counted in the requests after them.

use std::collections::{BTreeMap, BTreeSet};

use sip_message::{SipRequest, SipResponse};

use crate::keepalive_shift::{count_difference, net_cseq, Shift};
use crate::ReplicatedB2buaSut;

/// What one UA logically observed during a scenario, in order. Tokens embed the
/// dialog identifiers so the differential compare is strict on From/To/CSeq.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observation {
    /// Ordered tokens alice (caller) observed.
    pub alice: Vec<String>,
    /// Ordered tokens bob (callee) observed.
    pub bob: Vec<String>,
    /// Final call disposition as recorded in the CDR end-event (the externally
    /// meaningful outcome: normal hangup / cancelled / etc.).
    pub disposition: String,
    /// Per UA, the datagram its last token was read from — what a rung is
    /// byte-identical to.
    last_datagram: [Option<Vec<u8>>; 2],
    /// Per UA, the CSeqs of the B2BUA's keepalive OPTIONS it answered, by the
    /// From tag of their dialog.
    keepalives: [BTreeMap<String, BTreeSet<u32>>; 2],
    /// Per UA, the From and To tags of each keepalive it answered.
    keepalive_dialogs: [BTreeSet<(String, String)>; 2],
    /// Per UA, the From and To tags of each other datagram it observed.
    dialogs: [BTreeSet<(String, String)>; 2],
}

impl Observation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a response a UA observed, as `RESP <status> cseq=<n>` — or fold
    /// it into the previous token when it is that datagram again (a rung).
    /// Returns whether a token was appended.
    pub fn resp(&mut self, who: Who, r: &SipResponse) -> bool {
        let tags = (r.from().tag().unwrap_or_default(), r.to().tag().unwrap_or_default());
        self.dialogs[who as usize].insert((tags.0.to_string(), tags.1.to_string()));
        let tok = response_token(r.status(), r.cseq().seq());
        self.observe(who, r.image(), tok)
    }

    /// Record a request a UA observed with its dialog identifiers, as
    /// `REQ <method> cseq=<n> from=<tag> to=<tag>`, the CSeq net of the
    /// keepalives its dialog carried before it — or fold it into the previous
    /// token when it is that datagram again (a rung). Returns whether a token
    /// was appended.
    pub fn req(&mut self, who: Who, r: &SipRequest) -> bool {
        let from = r.from().tag().unwrap_or_default();
        let to = r.to().tag().unwrap_or_default();
        self.dialogs[who as usize].insert((from.to_string(), to.to_string()));
        let none = BTreeSet::new();
        let keepalives = self.keepalives[who as usize].get(from).unwrap_or(&none);
        let tok = request_token(
            r.method().as_str(),
            net_cseq(r.cseq().seq(), 0, keepalives),
            from,
            r.to().tag().unwrap_or_default(),
        );
        self.observe(who, r.image(), tok)
    }

    /// Record the B2BUA's keepalive OPTIONS `r` a UA answered: no token, its
    /// CSeq kept apart, a repeat of it counted once.
    pub fn keepalive(&mut self, who: Who, r: &SipRequest) {
        let from = r.from().tag().unwrap_or_default().to_string();
        let to = r.to().tag().unwrap_or_default().to_string();
        self.keepalives[who as usize].entry(from.clone()).or_default().insert(r.cseq().seq());
        self.keepalive_dialogs[who as usize].insert((from, to));
    }

    /// A keepalive `who` answered whose tags name no dialog its other
    /// datagrams carried, either way round: a re-minted tag.
    fn stray_keepalive(&self, who: Who) -> Option<&(String, String)> {
        let dialogs = &self.dialogs[who as usize];
        self.keepalive_dialogs[who as usize].iter().find(|(from, to)| {
            let reversed = (to.clone(), from.clone());
            !dialogs.contains(&(from.clone(), to.clone())) && !dialogs.contains(&reversed)
        })
    }

    /// How many keepalives `who` answered.
    fn keepalive_count(&self, who: Who) -> usize {
        self.keepalives[who as usize].values().map(BTreeSet::len).sum()
    }

    /// The fold: a datagram byte-identical to the one `who` observed last is a
    /// rung of that token's ladder and appends nothing; any other datagram —
    /// including one that differs from its predecessor by a single byte — is
    /// the next token.
    fn observe(&mut self, who: Who, datagram: &[u8], tok: String) -> bool {
        let last = &mut self.last_datagram[who as usize];
        if last.as_deref() == Some(datagram) {
            return false;
        }
        *last = Some(datagram.to_vec());
        match who {
            Who::Alice => self.alice.push(tok),
            Who::Bob => self.bob.push(tok),
        }
        true
    }
}

/// The token of a response a UA observed: `RESP <status> cseq=<n>`.
pub fn response_token(status: u16, cseq: u32) -> String {
    format!("RESP {status} cseq={cseq}")
}

/// The token of a request a UA observed, with its dialog identifiers:
/// `REQ <method> cseq=<n> from=<tag> to=<tag>`.
pub fn request_token(method: &str, cseq: u32, from_tag: &str, to_tag: &str) -> String {
    format!("REQ {method} cseq={cseq} from={from_tag} to={to_tag}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Alice,
    Bob,
}

/// Strict differential assertion: the variant (failover) observation must equal
/// the baseline (clean) observation, token-for-token, including the embedded
/// From/To tags and CSeq, and the final CDR disposition; each UA's keepalives
/// as many as `shift` allows. Panics with a precise diff on mismatch.
pub fn assert_transparent(cell: &str, baseline: &Observation, variant: &Observation, shift: Shift) {
    for who in [Who::Alice, Who::Bob] {
        let (uncut, cut) = (baseline.keepalive_count(who), variant.keepalive_count(who));
        if let Some(why) = count_difference(uncut, cut, shift) {
            panic!("[{cell}] TRANSPARENCY VIOLATION in {who:?}'s keepalives: {why}");
        }
        if let Some((from, to)) = variant.stray_keepalive(who) {
            panic!(
                "[{cell}] TRANSPARENCY VIOLATION in {who:?}'s keepalives: from={from} to={to} \
                 names no dialog of its other datagrams"
            );
        }
    }
    assert_eq!(
        baseline.alice, variant.alice,
        "[{cell}] TRANSPARENCY VIOLATION on the caller (alice) leg: the failover \
         changed what alice observed.\n  baseline = {:#?}\n  variant  = {:#?}",
        baseline.alice, variant.alice,
    );
    assert_eq!(
        baseline.bob, variant.bob,
        "[{cell}] TRANSPARENCY VIOLATION on the callee (bob) leg: the failover \
         changed what bob observed (a re-minted b-leg tag or broken CSeq shows \
         here).\n  baseline = {:#?}\n  variant  = {:#?}",
        baseline.bob, variant.bob,
    );
    assert_eq!(
        baseline.disposition, variant.disposition,
        "[{cell}] the final CDR disposition differs between the clean and \
         failover runs: baseline={:?} variant={:?}",
        baseline.disposition, variant.disposition,
    );
}

/// The end-state observed on one node after the call terminated + flushed.
#[derive(Clone, Debug)]
pub struct NodeEndState {
    pub ordinal: String,
    pub alive: bool,
    pub active_calls: usize,
    pub lock_count: usize,
    /// The call timers the node holds armed.
    pub call_timers: u64,
    /// The SIP transactions the node holds, their RFC lingering waited out.
    pub transactions: usize,
    pub residual_pri: Vec<String>,
    pub residual_bak: Vec<String>,
    /// The store entries the node's reaper sweep corrected.
    pub store_reconciled: u64,
}

impl NodeEndState {
    /// The end state of `node`, named `ordinal`, for the call whose primary is
    /// `primary_ord`.
    pub(crate) fn of(node: &ReplicatedB2buaSut, primary_ord: &str, ordinal: &str) -> Self {
        let alive = node.is_ready() || node.active_calls() > 0 || node.lock_count() > 0;
        NodeEndState {
            ordinal: ordinal.to_string(),
            alive,
            active_calls: node.active_calls(),
            lock_count: node.lock_count(),
            call_timers: node.call_timers(),
            transactions: node.transactions(),
            residual_pri: node.scan_primary(primary_ord),
            residual_bak: node.scan_backed_up(primary_ord),
            store_reconciled: node.metrics().store_reconciled_total(),
        }
    }
}

/// The universal post-condition checked a few simulated seconds after every
/// scenario terminates (baseline + variant). Aggregates both nodes + the limiter.
#[derive(Clone, Debug)]
pub struct TeardownSweep {
    pub nodes: Vec<NodeEndState>,
    pub cdr_count: usize,
    pub limiter_total: i64,
    /// The poisoned locks recovered and the tasks restarted during the cell.
    pub shell_faults: u64,
}

impl TeardownSweep {
    /// Assert everything cleared: no held context, call timer or SIP
    /// transaction on any alive node, the limiter drained to zero, exactly
    /// one CDR written for the call, and no store correction, poisoned lock
    /// or task restart met on the way.
    pub fn assert_clean(&self, cell: &str) {
        for n in &self.nodes {
            if !n.alive {
                continue;
            }
            assert_eq!(
                n.active_calls, 0,
                "[{cell}] node {} still holds {} active call(s) after teardown",
                n.ordinal, n.active_calls,
            );
            assert_eq!(
                n.lock_count, 0,
                "[{cell}] node {} leaked {} per-call lock(s) after teardown (orphan-reject leak)",
                n.ordinal, n.lock_count,
            );
            assert_eq!(
                n.call_timers, 0,
                "[{cell}] node {} still holds {} call timer(s) armed after teardown",
                n.ordinal, n.call_timers,
            );
            assert_eq!(
                n.transactions, 0,
                "[{cell}] node {} still holds {} SIP transaction(s) after teardown",
                n.ordinal, n.transactions,
            );
            assert!(
                n.residual_pri.is_empty(),
                "[{cell}] node {} left {} residual pri: Element(s) {:?} — a later reboot could resurrect them",
                n.ordinal, n.residual_pri.len(), n.residual_pri,
            );
            assert!(
                n.residual_bak.is_empty(),
                "[{cell}] node {} left {} residual bak: Element(s) {:?} — a later reboot could resurrect them",
                n.ordinal, n.residual_bak.len(), n.residual_bak,
            );
            assert_eq!(
                n.store_reconciled, 0,
                "[{cell}] node {} store defect: the reaper sweep corrected {} entr(ies)",
                n.ordinal, n.store_reconciled,
            );
        }
        assert_eq!(
            self.shell_faults, 0,
            "[{cell}] shell defect: {} poisoned lock(s) recovered or task(s) restarted",
            self.shell_faults,
        );
        assert!(
            self.cdr_count >= 1,
            "[{cell}] no CDR was written for the call (expected one end-event after the flush window)",
        );
        assert_eq!(
            self.cdr_count, 1,
            "[{cell}] {} CDRs were written for the call: one node discharges it",
            self.cdr_count,
        );
        assert_eq!(
            self.limiter_total, 0,
            "[{cell}] the call limiter did not drain: {} hold(s) still outstanding",
            self.limiter_total,
        );
    }
}

#[cfg(test)]
mod tests {
    use sip_message::parser::custom::CustomParser;
    use sip_message::{SipMessage, SipParser};

    use super::*;

    const INVITE: &str = "INVITE sip:bob@127.0.0.1:5070 SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\r\nFrom: <sip:alice@127.0.0.1>;tag=ftag\r\nTo: <sip:bob@127.0.0.1>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
    const OK_200: &str = "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\r\nFrom: <sip:alice@127.0.0.1>;tag=ftag\r\nTo: <sip:bob@127.0.0.1>;tag=btag\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
    const ACK: &str = "ACK sip:bob@127.0.0.1:5070 SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK2\r\nFrom: <sip:alice@127.0.0.1>;tag=ftag\r\nTo: <sip:bob@127.0.0.1>;tag=btag\r\nCall-ID: c1\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n";

    fn request(raw: &str) -> SipRequest {
        match CustomParser::new().parse(raw.as_bytes()).expect("fixture parses") {
            SipMessage::Request(r) => r,
            SipMessage::Response(_) => panic!("fixture is a request"),
        }
    }

    fn response(raw: &str) -> SipResponse {
        match CustomParser::new().parse(raw.as_bytes()).expect("fixture parses") {
            SipMessage::Response(r) => r,
            SipMessage::Request(_) => panic!("fixture is a response"),
        }
    }

    fn sample() -> Observation {
        let mut o = Observation::new();
        o.req(Who::Bob, &request(INVITE));
        o.resp(Who::Alice, &response(OK_200));
        o.req(Who::Bob, &request(ACK));
        o.disposition = "terminated".into();
        o
    }

    #[test]
    fn tokens_carry_the_dialog_identifiers() {
        let o = sample();
        assert_eq!(o.alice, vec!["RESP 200 cseq=1"]);
        assert_eq!(
            o.bob,
            vec!["REQ INVITE cseq=1 from=ftag to=", "REQ ACK cseq=1 from=ftag to=btag"]
        );
    }

    /// The rungs of a ladder — the same datagram again, however many times —
    /// fold into the token the original produced, so a window that held open
    /// for more rungs compares equal to one that held open for fewer.
    #[test]
    fn byte_identical_rungs_fold_into_one_token() {
        let mut variant = sample();
        for _ in 0..4 {
            assert!(!variant.resp(Who::Alice, &response(OK_200)), "a rung appends no token");
        }
        assert_eq!(variant.alice, sample().alice);
        assert_transparent("self", &sample(), &variant, Shift::Unmoved); // does not panic
    }

    /// A repeat that is not the datagram — a re-composed 2xx — is a token of
    /// its own and fails the compare against a baseline that saw one.
    #[test]
    #[should_panic(expected = "TRANSPARENCY VIOLATION on the caller")]
    fn a_differing_repeat_is_its_own_token_and_fails_the_oracle() {
        let mut variant = sample();
        let recomposed = OK_200.replace("branch=z9hG4bK1", "branch=z9hG4bK1;rport");
        assert!(
            variant.resp(Who::Alice, &response(&recomposed)),
            "a differing datagram is a token"
        );
        assert_eq!(variant.alice, vec!["RESP 200 cseq=1", "RESP 200 cseq=1"]);
        assert_transparent("self", &sample(), &variant, Shift::Unmoved);
    }

    /// The fold reads one emitter's stream: the same datagram again after
    /// another one intervened is not consecutive, and is a token.
    #[test]
    fn only_a_consecutive_repeat_folds() {
        let mut o = Observation::new();
        o.req(Who::Bob, &request(INVITE));
        o.req(Who::Bob, &request(ACK));
        assert!(o.req(Who::Bob, &request(INVITE)), "not consecutive, so not a rung");
        assert_eq!(o.bob.len(), 3);
    }

    #[test]
    fn identical_observations_are_transparent() {
        assert_transparent("self", &sample(), &sample(), Shift::Unmoved); // does not panic
    }

    #[test]
    #[should_panic(expected = "TRANSPARENCY VIOLATION on the callee")]
    fn a_remined_bleg_tag_fails_the_oracle() {
        let base = sample();
        let mut variant = sample();
        // Simulate a takeover that re-minted the b-leg To-tag on the ACK.
        variant.bob[1] = "REQ ACK cseq=1 from=ftag to=DIFFERENT".into();
        assert_transparent("self", &base, &variant, Shift::Unmoved);
    }

    /// An in-dialog request of the B2BUA toward bob, `method` at `cseq`.
    fn toward_bob(method: &str, cseq: u32) -> SipRequest {
        request(&format!(
            "{method} sip:bob@127.0.0.1:5070 SIP/2.0\r\nMax-Forwards: 70\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{cseq}\r\nFrom: <sip:alice@127.0.0.1>;tag=ftag\r\nTo: <sip:bob@127.0.0.1>;tag=btag\r\nCall-ID: c1\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
        ))
    }

    /// The clean run's BYE at CSeq 2, and the failover run's at CSeq 3 behind
    /// a keepalive at 2.
    fn bye_behind_a_keepalive() -> (Observation, Observation) {
        let mut base = sample();
        base.req(Who::Bob, &toward_bob("BYE", 2));
        let mut variant = sample();
        variant.keepalive(Who::Bob, &toward_bob("OPTIONS", 2));
        variant.req(Who::Bob, &toward_bob("BYE", 3));
        (base, variant)
    }

    /// A keepalive the reclaim brought earlier is no token, and the BYE after
    /// it compares net of its CSeq.
    #[test]
    fn a_keepalive_brought_earlier_by_the_reclaim_folds() {
        let (base, variant) = bye_behind_a_keepalive();
        assert_eq!(base.bob, variant.bob, "the BYE's CSeq is net of the keepalive");
        assert_transparent("self", &base, &variant, Shift::Reclaimed);
    }

    /// A keepalive whose To tag the failover re-minted fails.
    #[test]
    #[should_panic(expected = "names no dialog of its other datagrams")]
    fn a_keepalive_with_a_reminted_tag_fails_the_oracle() {
        let (base, mut variant) = bye_behind_a_keepalive();
        let reminted = toward_bob("OPTIONS", 2).image().to_vec();
        let reminted = String::from_utf8(reminted).unwrap().replace("tag=btag", "tag=other");
        variant.keepalive(Who::Bob, &request(&reminted));
        assert_transparent("self", &base, &variant, Shift::Reclaimed);
    }

    /// With no reclaim, a keepalive more than the clean run's fails.
    #[test]
    #[should_panic(expected = "TRANSPARENCY VIOLATION in Bob's keepalives")]
    fn a_keepalive_more_with_no_reclaim_fails_the_oracle() {
        let (base, variant) = bye_behind_a_keepalive();
        assert_transparent("self", &base, &variant, Shift::TakenOver);
    }

    #[test]
    #[should_panic(expected = "disposition differs")]
    fn a_lost_cdr_fails_the_oracle() {
        let base = sample();
        let mut variant = sample();
        variant.disposition = "no-cdr".into();
        assert_transparent("self", &base, &variant, Shift::Unmoved);
    }

    #[test]
    #[should_panic(expected = "shell defect: 1 poisoned lock(s)")]
    fn a_shell_fault_fails_the_sweep() {
        let sweep =
            TeardownSweep { nodes: vec![], cdr_count: 1, limiter_total: 0, shell_faults: 1 };
        sweep.assert_clean("self");
    }

    #[test]
    #[should_panic(expected = "did not drain")]
    fn an_outstanding_limiter_hold_fails_the_sweep() {
        let sweep =
            TeardownSweep { nodes: vec![], cdr_count: 1, limiter_total: 1, shell_faults: 0 };
        sweep.assert_clean("self");
    }

    /// A sweep of one alive node holding what `node` sets, one CDR written.
    fn one_node(node: impl FnOnce(&mut NodeEndState)) -> TeardownSweep {
        let mut end = NodeEndState {
            ordinal: "b1".into(),
            alive: true,
            active_calls: 0,
            lock_count: 0,
            call_timers: 0,
            transactions: 0,
            residual_pri: vec![],
            residual_bak: vec![],
            store_reconciled: 0,
        };
        node(&mut end);
        TeardownSweep { nodes: vec![end], cdr_count: 1, limiter_total: 0, shell_faults: 0 }
    }

    #[test]
    fn a_node_holding_nothing_passes_the_sweep() {
        one_node(|_| {}).assert_clean("self");
    }

    #[test]
    #[should_panic(expected = "still holds 1 active call")]
    fn a_leaked_active_call_fails_the_sweep() {
        one_node(|n| n.active_calls = 1).assert_clean("self");
    }

    #[test]
    #[should_panic(expected = "call timer(s) armed")]
    fn a_leaked_call_timer_fails_the_sweep() {
        one_node(|n| n.call_timers = 1).assert_clean("self");
    }

    #[test]
    #[should_panic(expected = "SIP transaction(s)")]
    fn a_transaction_left_fails_the_sweep() {
        one_node(|n| n.transactions = 1).assert_clean("self");
    }

    #[test]
    #[should_panic(expected = "no CDR")]
    fn a_missing_cdr_fails_the_sweep() {
        let sweep =
            TeardownSweep { nodes: vec![], cdr_count: 0, limiter_total: 0, shell_faults: 0 };
        sweep.assert_clean("self");
    }

    #[test]
    #[should_panic(expected = "one node discharges it")]
    fn a_call_discharged_twice_fails_the_sweep() {
        let sweep =
            TeardownSweep { nodes: vec![], cdr_count: 2, limiter_total: 0, shell_faults: 0 };
        sweep.assert_clean("self");
    }
}
