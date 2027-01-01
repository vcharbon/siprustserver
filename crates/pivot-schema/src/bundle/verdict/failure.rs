//! The failure vocabulary of the verdict: one variant per site, each carrying
//! the site and the evidence as data, and the datagram identity and gate a
//! datagram failure names.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::violation::RfcRule;

mod display;

/// The structural identity of one datagram a failure names. Fields, never
/// prose: the post-run confrontation builds its substitution probes from these,
/// so nothing downstream re-parses a description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Arrived {
    /// A request.
    Request {
        /// Its method, as its start line spells it.
        method: String,
        /// The number of its CSeq.
        cseq: u32,
    },
    /// A response, with the transaction it answers.
    Response {
        /// Its status code.
        status: u16,
        /// Its reason phrase, as sent.
        reason: String,
        /// The method of its CSeq: the request it answers.
        cseq_method: String,
        /// The number of its CSeq.
        cseq: u32,
    },
    /// Bytes no SIP message parsed out of.
    Unreadable,
}

impl std::fmt::Display for Arrived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Arrived::Request { method, cseq } => write!(f, "{method} (CSeq {cseq} {method})"),
            Arrived::Response { status, reason, cseq_method, cseq } => {
                write!(f, "{status} {reason} to {cseq_method} (CSeq {cseq})")
            }
            Arrived::Unreadable => write!(f, "an unreadable message"),
        }
    }
}

/// What a refusing expect gated on: its discriminator, as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum GatedOn {
    /// A request, by method.
    Request {
        /// The method the step waits for.
        method: String,
    },
    /// A response, by status and — where the document states it — the CSeq
    /// method of the transaction it answers.
    Response {
        /// The status the step waits for.
        status: u16,
        /// The method of the request the response is to answer; absent where
        /// the document states none, and any transaction's response matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cseq_method: Option<String>,
    },
}

impl std::fmt::Display for GatedOn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GatedOn::Request { method } => write!(f, "{method}"),
            GatedOn::Response { status, cseq_method: Some(m) } => write!(f, "{status} to {m}"),
            GatedOn::Response { status, cseq_method: None } => write!(f, "{status}"),
        }
    }
}

/// One thing that went wrong, its site and its evidence. Each variant says who
/// answers for it: the system under test, the document (a fault of the cut or
/// of the author), the lane that ran it, or the run itself. There is no
/// catch-all variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "failure", rename_all = "kebab-case")]
pub enum Failure {
    /// The document does not compile to a plan: the document's fault, and
    /// nothing was dialled.
    PlanRefused {
        /// Every refusal of the compilation.
        detail: String,
    },
    /// Nothing an `expect` waits for came inside its budget: the system did not
    /// send the message, or not on this leg. It ends the script, so every later
    /// step is unrun rather than failed. A dwell on the simulated clock never
    /// explains it: virtual time costs nothing.
    ExpectTimedOut {
        /// The `expect` that waited.
        step: String,
        /// The leg it waited on.
        leg: String,
        /// The message it waited for (`200 to INVITE`, `BYE`).
        gated_on: String,
        /// The step's budget, in ms of the run's clock, counted from when it
        /// could first be met: the previous step done and its dwell elapsed.
        within_ms: u64,
    },
    /// The system sent a datagram the armed `expect` of its leg does not match,
    /// and no background policy answers it. The run goes on, since the awaited
    /// message may still come; a final on the very transaction the step waits
    /// on leaves nothing to wait for, and retires the step or ends the script.
    UnmatchedDatagram {
        /// The armed `expect` the datagram came closest to.
        step: String,
        /// The leg it arrived on.
        leg: String,
        /// The message that step waits for.
        gated_on: GatedOn,
        /// Why the step refused it, in its closest gate's words: its method or
        /// status, its fork, or the body the document states.
        reason: String,
        /// The datagram that came instead.
        arrived: Arrived,
    },
    /// An `expect` of the `100` to an INVITE the leg sent met that
    /// transaction's final first. Up to 200 in `after_ms`, the system broke no
    /// rule; past it, the system owed a 100 and sent none (RFC 3261 §17.2.1).
    /// The step is retired and the final goes on to the step behind it.
    TryingOmitted {
        /// The `expect` of the 100.
        step: String,
        /// The leg the INVITE left on.
        leg: String,
        /// The final that came in its place.
        arrived: Arrived,
        /// The final's arrival, in ms from the INVITE's emission.
        after_ms: u64,
    },
    /// The system sent a datagram no step of its leg was waiting for, or one it
    /// may not send there: `detail` then says which. The run goes on.
    UnexpectedDatagram {
        /// The leg it arrived on; `(actor <id>)` where it names none of that
        /// actor's legs.
        leg: String,
        /// The datagram.
        arrived: Arrived,
        /// Why it is refused, beyond being unscripted: no leg claims it, its
        /// CSeq skips or goes back (RFC 3261 §12.2.1.1), or it names no dialog
        /// its leg holds and was answered 481 (§12.2.2).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// The system sent something after a flow that had COMPLETED, while the run
    /// waited for it to settle, or inside the silence the document states.
    /// Only the first such datagram is listed; the recording holds the others.
    DatagramAfterFlow {
        /// The leg it arrived on.
        leg: String,
        /// The datagram.
        arrived: Arrived,
    },
    /// The system sent a copy over TCP or TLS of a message a connection carries
    /// once (RFC 3261 §17.1.1.2, §17.1.2.2, §17.2.1), one no step claims: a
    /// claimed one's copy is a [`Failure::RetransmitCountMismatch`].
    CopyOverConnection {
        /// The leg the copy arrived on.
        leg: String,
        /// The message it repeats.
        arrived: Arrived,
    },
    /// The system never acknowledged a non-2xx final a scripted leg sent to its
    /// INVITE: Timer H ran out (RFC 3261 §17.2.1) with the ACK it owed on the
    /// INVITE's branch (§17.1.1.3) still missing.
    FinalUnacknowledged {
        /// The leg that sent the final.
        leg: String,
        /// The final's status.
        status: u16,
        /// The CSeq number of the INVITE it answers.
        cseq: u32,
    },
    /// The system never answered an INVITE a scripted leg sent, not even with a
    /// provisional: Timer B ran out (RFC 3261 §17.1.1.2).
    InviteUnanswered {
        /// The leg that sent the INVITE.
        leg: String,
        /// The INVITE's CSeq number.
        cseq: u32,
    },
    /// A check did not hold: on a message the system sent, or on the system
    /// once the run had settled. The message was taken and the run went on.
    CheckFailed {
        /// What was checked: `step "<id>"`, `postcondition`, `post-run cleanup`
        /// (what the system still held once the calls were over) or `per-side
        /// source` (the address it sent a request from).
        site: String,
        /// What was read: a check's own selector, `header(<name>)` for a header
        /// the step states, `body` for the body's type, `cseq` for the INVITE
        /// an ACK step acknowledges, `sut.reaped`, `request.source`.
        field: String,
        /// How it was compared: `eq`, `regex`, `exists` or `absent`; `type` for
        /// a body (none, its media type, a multipart's part types);
        /// `sent-invite` for the CSeq of an INVITE the leg sent; `reaped`.
        op: String,
        /// What the document states, `${…}` resolved; empty for `exists` and
        /// `absent` of a check.
        expected: String,
        /// What the run read: `absent` where there was nothing, `unreadable:
        /// <why>` where the field could not be read.
        observed: String,
    },
    /// A `${…}` of a check's value could not be resolved when it was read: the
    /// document names a fact the run had not learnt.
    AccessorUnresolved {
        /// The check whose value holds it.
        site: String,
        /// The accessor, and why it has no value.
        detail: String,
    },
    /// The run could not compose or send a message. A refused composition is
    /// the document's fault, a refused send the lane's; the system did nothing.
    SendFailed {
        /// The `send`; `(background)`, `(foreign dialog)`, `(unscripted)` or
        /// `(close)` for a message no step states.
        step: String,
        /// The leg it was for.
        leg: String,
        /// Why it was not sent.
        detail: String,
    },
    /// The run did not settle inside the document's `settle_budget_ms` once its
    /// script had ended. What is `open` says whose fault it is: most often the
    /// system did not end a call or a transaction.
    SettleTimedOut {
        /// The budget, in ms of the run's clock.
        budget_ms: u64,
        /// What was still up: the calls the system reports active, a flow not
        /// completed, a leg's non-2xx final awaiting its ACK or INVITE awaiting
        /// its final, what the generic close of a leg still waited for.
        open: Vec<String>,
    },
    /// The traffic a background policy answered breaks the bound the document
    /// states on it: the system sent too much of it, or too little.
    BackgroundCount {
        /// The actor whose policy it is.
        actor: String,
        /// The method the policy answers.
        method: String,
        /// The bound the document states.
        bound: String,
        /// How many the policy answered, over the whole run.
        observed: u32,
    },
    /// The call records the system wrote are not those the document states.
    CdrMismatch {
        /// The number of records, or the check some record was to satisfy.
        expected: String,
        /// The records found, the first few quoted.
        observed: String,
    },
    /// The flow stopped short with no step failing: the run was told to hang
    /// up, or no step left could ever run. The steps a failure kept from
    /// running are under `abandoned.pending` instead.
    FlowIncomplete {
        /// The flow nodes that never completed.
        pending: Vec<String>,
    },
    /// The document states a deviation the run cannot emit. A compliant message
    /// in its place would not reproduce the defect, so the run refuses: a limit
    /// of the tool, never the system's fault.
    DeviationUnimplemented {
        /// The deviation's id.
        deviation: String,
        /// Its kind, as the document states it.
        kind: String,
        /// The step it applies to; null where it names none.
        step: Option<String>,
        /// What the run cannot do.
        reason: String,
    },
    /// The document holds an `inject` and the lane supplied no injector: the
    /// case does not run on this lane.
    InjectorMissing {
        /// The `inject` node.
        node: String,
        /// The action it asks for.
        action: String,
    },
    /// The lane's injector refused or failed an `inject`: the lane's fault, and
    /// the script ends there.
    InjectRefused {
        /// The `inject` node.
        node: String,
        /// The action it asks for.
        action: String,
        /// The injector's own words.
        reason: String,
    },
    /// The lane's injector did not answer an `inject` in time: the lane's
    /// fault, and the script ends there.
    InjectTimedOut {
        /// The `inject` node.
        node: String,
        /// The action it asks for.
        action: String,
        /// How long the injector had, in ms.
        within_ms: u64,
    },
    /// A `send` awaits a lane event the lane does not report: the case does not
    /// run on this lane, and nothing was dialled.
    LaneEventUnsupported {
        /// The `send` that awaits it.
        step: String,
        /// The event it awaits.
        event: String,
    },
    /// The lane event a `send` awaits did not occur inside the step's budget:
    /// what the system was to do never happened, or the lane did not see it.
    /// The script ends there.
    LaneEventMissing {
        /// The `send` that awaited it.
        step: String,
        /// The leg it was to leave on.
        leg: String,
        /// The event.
        event: String,
        /// The step's budget, in ms from the end of its dwell.
        within_ms: u64,
    },
    /// The lane bound no number for an identity the run needs, so the run
    /// refuses before it dials: the lane's numbers, or a document naming an
    /// identity the lane does not hold.
    IdentityUnbound {
        /// What needs the number: the leg, and how it claims its call.
        site: String,
        /// The identity's name in the document.
        identity: String,
        /// What the lane bound instead.
        detail: String,
    },
    /// A socket closed or failed under the run: the host's or the lane's fault
    /// unless the system closed the connection.
    TransportClosed {
        /// The actor whose socket it is.
        actor: String,
        /// The transport's own words.
        detail: String,
    },
    /// The run's evidence could not be written to disk: the host's fault.
    RecordingFailed {
        /// The file, and the error.
        detail: String,
    },
    /// The run stopped making progress, its clock no longer advancing or its
    /// wall time spent: a hang, of the run or of a system it hosts.
    RunStalled {
        /// The part of the run it stalled in (`the flow`, `settle`).
        phase: String,
        /// What it was waiting for, then how long it tried.
        waiting_on: Vec<String>,
    },
    /// The run body never returned: a panic, in the run or in a system it
    /// hosts. The bundle is what the run had reached, and no lane rule passes
    /// such a cell. `stderr.txt` beside it holds the panic.
    RunUnwound {
        /// What is known of it: the panic's message where it was caught.
        detail: String,
    },
    /// The document states an RFC violation the SYSTEM UNDER TEST is to emit.
    /// Such a violation gates and nothing verifies it, so the run fails rather
    /// than pass the claim.
    RfcViolationUnverified {
        /// The rule the document says is broken.
        #[schemars(with = "crate::violation::RuleToken")]
        rule: RfcRule,
        /// The step whose message breaks it.
        step: String,
        /// Who emits it: `sut`.
        emitter: String,
    },
    /// A message was retransmitted more or fewer times than its sender owed. On
    /// an `expect` the system paced the copies; on a `send` the run did, and a
    /// difference is the run's own defect. It gates on every lane. Counts are
    /// copies beyond the first message.
    RetransmitCountMismatch {
        /// The step whose message it is.
        step: String,
        /// The leg it rides.
        leg: String,
        /// The copies the document states.
        declared: u32,
        /// The copies owed in this run; 0 for a message a connection carries
        /// once. On a `send`, the document's; of an ACK, one per copy of the
        /// final it answers. On an `expect`, what the RFC's timers put in the
        /// time the message had; of an ACK to a final the run sent, one per
        /// copy of it sent after that ACK; the document's where neither holds.
        expected: u32,
        /// The copies the run saw.
        observed: u32,
    },
    /// A `cseq-override` on a message whose CSeq the run does not choose (an
    /// ACK, a CANCEL, a response): the document's fault. The run refuses rather
    /// than send a compliant number.
    CseqOverrideRefused {
        /// The `send` it applies to.
        step: String,
        /// The leg it was for.
        leg: String,
        /// The deviation's id.
        deviation: String,
        /// Why the number is not the run's to choose.
        reason: String,
    },
    /// A message composed under a `verbatim-emission` or `raw-order` deviation
    /// does not carry the stored headers as the document holds them: a limit of
    /// the tool, and the message was not sent.
    EmissionNotPreserved {
        /// The `send` it applies to.
        step: String,
        /// The leg it was for.
        leg: String,
        /// The deviation's id.
        deviation: String,
        /// The first difference.
        detail: String,
    },
    /// A timer of the system's (`timer_linked`) ran for another time than the
    /// document declares, by more than the run accepts.
    TimingOutOfTolerance {
        /// The `expect` of what the timer makes the system send.
        step: String,
        /// The leg it arrived on.
        leg: String,
        /// The time the document declares, from the dwell's anchor.
        declared_ms: u64,
        /// The time this run measured, from the same anchor.
        observed_ms: u64,
        /// The difference the run accepts, either way.
        tolerance_ms: u64,
    },
    /// The run configuration states headers for a call the run does not dial,
    /// so they would reach nothing: the lane's fault.
    CallDirectiveUnplaced {
        /// The call id the configuration names.
        call: String,
        /// Whether the document holds no such call, or the run sends no INVITE
        /// for it.
        detail: String,
    },
    /// A `send` declares `retransmits` for a message that retransmits on no
    /// timer of its own. A lint error of the document the run met all the same:
    /// a fault of what generated it.
    RetransmitLadderRefused {
        /// The `send`.
        step: String,
        /// The leg it was for.
        leg: String,
        /// Why the message has no ladder.
        detail: String,
    },
    /// The system dialled another party than the capture shows: a leg claimed
    /// by arrival order took an INVITE for another user than the one the
    /// document holds for its callee. The call went on.
    DialledUserDiffers {
        /// The leg that took the INVITE.
        leg: String,
        /// The callee identity the leg's attempt dials.
        identity: String,
        /// The user the capture shows that leg receive.
        captured: String,
        /// The Request-URI user of the INVITE the system sent.
        dialled: String,
    },
    /// The system lost audio a party sent: what its listener missed is past
    /// what the lane's listener quality fails at. Also a stream that was to be
    /// heard and that its own endpoint never played.
    MediaLost {
        /// The stream, as an index of the document's `media.streams`.
        stream: usize,
        /// The leg of the party that plays it.
        from_leg: String,
        /// The leg that was to hear it; absent where no endpoint did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_leg: Option<String>,
        /// True where its start was cut, false where it was lost after it.
        at_start: bool,
        /// How much was missed, in ms of audio.
        lost_ms: u64,
        /// The loss a listener fails past, in ms.
        fails_past_ms: u64,
    },
    /// The system lost most of each of several talks a party said one after
    /// another: each too short to fail alone, together past what a listener
    /// fails at.
    MediaSilent {
        /// The leg of the party that spoke.
        from_leg: String,
        /// The talks, as indexes of the document's `media.streams`.
        streams: Vec<usize>,
        /// How much of them was missed, in ms of audio.
        missed_ms: u64,
        /// The loss a listener fails past, in ms.
        fails_past_ms: u64,
    },
    /// The system sent packets that the party of a leg of SRTP media could not
    /// take, none a stranger's: in clear, of which one fails, or under a wrong
    /// key or a used number, which fail past a listener's loss.
    MediaNotSecured {
        /// The leg they reached.
        leg: String,
        /// RTP packets in clear.
        plain: u64,
        /// RTCP packets in clear.
        plain_rtcp: u64,
        /// RTP packets protected under another key than the leg's descriptions
        /// state.
        unauthenticated: u64,
        /// RTP packets numbered as others before them (RFC 3711 §3.3.2).
        repeated: u64,
        /// The audio, in ms, past which the last two fail together.
        fails_past_ms: u64,
    },
    /// The system sent a leg of RTP media packets still protected as the SRTP
    /// of the lane's other end: its party could hear none.
    MediaStillSecured {
        /// The leg they reached.
        leg: String,
        /// How many RTP packets.
        packets: u64,
    },
    /// The system's description to a party states a key it may not, no key the
    /// party may take (RFC 4568), or a stream the party refuses where its case
    /// does not (RFC 3264 §6).
    MediaKeyRefused {
        /// The leg of the party.
        leg: String,
        /// What is wrong with it, in words.
        fault: String,
        /// What was stated.
        detail: String,
    },
    /// A stream an endpoint was to play came out of the run with no outcome, or
    /// with several, where it has one: judged, not played for a stated reason,
    /// or ended before it was due. A defect of the run, never the system's.
    MediaUnaccounted {
        /// The stream, as an index of the document's `media.streams`.
        stream: usize,
        /// The leg of the party that was to play it.
        from_leg: String,
        /// How many outcomes it has.
        outcomes: u64,
    },
    /// The system let a stream through that no listener may hear (its `expect`
    /// says `nothing`), for longer than a listener's loss fails at.
    MediaHeard {
        /// The stream, as an index of the document's `media.streams`.
        stream: usize,
        /// The leg of the party that plays it.
        from_leg: String,
        /// The leg that heard it.
        to_leg: String,
        /// How long it was heard, in ms of audio.
        heard_ms: u64,
        /// The length it fails past, in ms.
        fails_past_ms: u64,
    },
    /// The system sent a party's audio to a socket no session description
    /// states.
    MediaDiverted {
        /// The leg whose audio was to go to its party.
        leg: String,
        /// The address the packets went to.
        socket: String,
        /// How many RTP packets went there.
        packets: u64,
    },
    /// The numbering of what the system sent a leg leapt under one SSRC (RFC
    /// 3550 §5.1), on a leg the document holds to clean numbering: a receiver
    /// reads a leap as loss.
    MediaLeapt {
        /// The leg that received it.
        leg: String,
        /// What leapt: `timestamp` or `sequence`.
        field: String,
        /// How many times.
        count: u64,
        /// The first leap, in the media rules' words.
        first: String,
    },
    /// A digit a party pressed did not reach its listener, or reached it as
    /// another.
    MediaEventLost {
        /// The stream it was pressed in, as an index of the document's
        /// `media.streams`.
        stream: usize,
        /// The leg of the party that pressed it.
        from_leg: String,
        /// The stream's telephone event, counted from 0.
        event: usize,
        /// The digit pressed, as its telephone-event code (RFC 4733 §3.2).
        digit: u8,
        /// The code heard in its place; absent where nothing was.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        heard: Option<u8>,
    },
    /// The system sent a leg a digit no party pressed toward it.
    MediaEventExtra {
        /// The leg that heard it.
        leg: String,
        /// The digit, as its telephone-event code (RFC 4733 §3.2).
        digit: u8,
    },
}

impl Failure {
    /// The flow step this failure names, where it names one. A failure about the
    /// run as a whole — a settle timeout, an unwind — names none.
    pub fn step(&self) -> Option<&str> {
        match self {
            Failure::ExpectTimedOut { step, .. }
            | Failure::UnmatchedDatagram { step, .. }
            | Failure::TryingOmitted { step, .. }
            | Failure::SendFailed { step, .. }
            | Failure::RetransmitCountMismatch { step, .. }
            | Failure::TimingOutOfTolerance { step, .. }
            | Failure::RetransmitLadderRefused { step, .. } => Some(step),
            Failure::DeviationUnimplemented { step, .. } => step.as_deref(),
            _ => None,
        }
    }
}
