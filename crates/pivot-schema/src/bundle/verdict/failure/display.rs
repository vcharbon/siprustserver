//! How a failure reads as one line of text, its site first.

use super::Failure;

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::PlanRefused { detail } => write!(f, "plan refused: {detail}"),
            Failure::ExpectTimedOut { step, leg, gated_on, within_ms } => write!(
                f,
                "expect {step:?} on leg {leg}: nothing matched {gated_on} within {within_ms} ms"
            ),
            Failure::UnmatchedDatagram { step, leg, gated_on, reason, arrived } => write!(
                f,
                "expect {step:?} on leg {leg} gated on {gated_on} ({reason}); {arrived} arrived instead"
            ),
            Failure::TryingOmitted { step, leg, arrived, after_ms } => write!(
                f,
                "expect {step:?} on leg {leg} gated on the 100 to INVITE; {arrived} arrived first, \
                 {after_ms} ms after the INVITE"
            ),
            Failure::UnexpectedDatagram { leg, arrived, detail: None } => {
                write!(f, "leg {leg} has no armed expect; {arrived} arrived")
            }
            Failure::UnexpectedDatagram { leg, arrived, detail: Some(detail) } => {
                write!(f, "leg {leg} has no armed expect; {arrived} arrived — {detail}")
            }
            Failure::DatagramAfterFlow { leg, arrived } => {
                write!(f, "leg {leg}: {arrived} arrived after the flow completed")
            }
            Failure::CopyOverConnection { leg, arrived } => {
                write!(f, "leg {leg}: {arrived} was sent again over a connection, which carries it once")
            }
            Failure::FinalUnacknowledged { leg, status, cseq } => write!(
                f,
                "leg {leg}: the {status} to INVITE CSeq {cseq} drew no ACK inside Timer H"
            ),
            Failure::InviteUnanswered { leg, cseq } => {
                write!(f, "leg {leg}: INVITE CSeq {cseq} drew no response inside Timer B")
            }
            Failure::CheckFailed { site, field, op, expected, observed } => write!(
                f,
                "{site}: check {field} {op} {expected:?} — observed {observed:?}"
            ),
            Failure::AccessorUnresolved { site, detail } => write!(f, "{site}: {detail}"),
            Failure::SendFailed { step, leg, detail } => {
                write!(f, "send {step:?} on leg {leg}: {detail}")
            }
            Failure::SettleTimedOut { budget_ms, open } => {
                write!(f, "did not settle within {budget_ms} ms; still open: {}", open.join(", "))
            }
            Failure::BackgroundCount { actor, method, bound, observed } => write!(
                f,
                "actor {actor}: {method} background count {observed} does not satisfy {bound}"
            ),
            Failure::CdrMismatch { expected, observed } => {
                write!(f, "CDR expectation {expected} — observed {observed}")
            }
            Failure::FlowIncomplete { pending } => {
                write!(f, "flow did not complete; pending: {}", pending.join(", "))
            }
            Failure::DeviationUnimplemented { deviation, kind, step, reason } => write!(
                f,
                "deviation {deviation:?} of kind {kind:?} (step {step:?}) cannot run: {reason}"
            ),
            Failure::InjectorMissing { node, action } => {
                write!(f, "inject {node:?} names action {action:?} and the lane supplied no injector")
            }
            Failure::InjectRefused { node, action, reason } => {
                write!(f, "inject {node:?} of action {action:?} was refused by the lane: {reason}")
            }
            Failure::InjectTimedOut { node, action, within_ms } => write!(
                f,
                "inject {node:?} of action {action:?} drew no answer from the lane within {within_ms} ms"
            ),
            Failure::LaneEventUnsupported { step, event } => {
                write!(f, "send {step:?} awaits lane event {event:?}, which the lane does not report")
            }
            Failure::LaneEventMissing { step, leg, event, within_ms } => write!(
                f,
                "send {step:?} on leg {leg} awaited lane event {event:?}, which did not occur within {within_ms} ms"
            ),
            Failure::IdentityUnbound { site, identity, detail } => {
                write!(f, "{site}: the lane bound no number for identity {identity:?} ({detail})")
            }
            Failure::TransportClosed { actor, detail } => {
                write!(f, "the socket of actor {actor} failed under the run: {detail}")
            }
            Failure::RecordingFailed { detail } => write!(f, "recording failed: {detail}"),
            Failure::RunStalled { phase, waiting_on } => write!(
                f,
                "the run stalled in {phase} with time no longer advancing; waiting on: {}",
                waiting_on.join(", ")
            ),
            Failure::RunUnwound { detail } => write!(f, "the run did not return: {detail}"),
            Failure::RfcViolationUnverified { rule, step, emitter } => write!(
                f,
                "rfc violation {rule} at step {step:?} is emitted by {emitter:?}, the system under test: it gates, and nothing verifies it"
            ),
            Failure::RetransmitCountMismatch { step, leg, declared, expected, observed } => write!(
                f,
                "step {step:?} on leg {leg} owes {expected} retransmission(s) (the document declares {declared}); the run saw {observed}"
            ),
            Failure::CseqOverrideRefused { step, leg, deviation, reason } => write!(
                f,
                "send {step:?} on leg {leg}: cseq-override {deviation:?} cannot be emitted — {reason}"
            ),
            Failure::EmissionNotPreserved { step, leg, deviation, detail } => write!(
                f,
                "send {step:?} on leg {leg}: deviation {deviation:?} states the stored block rides \
                 as held, and {detail}"
            ),
            Failure::TimingOutOfTolerance {
                step,
                leg,
                declared_ms,
                observed_ms,
                tolerance_ms,
            } => write!(
                f,
                "expect {step:?} on leg {leg} rides a timer the document measures at {declared_ms} ms; \
                 the run observed {observed_ms} ms, outside the stated ±{tolerance_ms} ms"
            ),
            Failure::CallDirectiveUnplaced { call, detail } => write!(
                f,
                "the run configuration directs call {call:?} and this run dials it nowhere: {detail}"
            ),
            Failure::RetransmitLadderRefused { step, leg, detail } => {
                write!(f, "send {step:?} on leg {leg} cannot pace its retransmits: {detail}")
            }
            Failure::DialledUserDiffers { leg, identity, captured, dialled } => write!(
                f,
                "leg {leg}, claimed by arrival order for identity {identity:?}: the system dialled \
                 user {dialled:?}, the capture shows {captured:?}"
            ),
            Failure::MediaLost { stream, from_leg, to_leg, at_start, lost_ms, fails_past_ms } => {
                let lost = if *at_start { "missed at its start" } else { "lost after its start" };
                let to = to_leg.as_deref().map_or("no endpoint".to_string(), |l| format!("leg {l}"));
                write!(
                    f,
                    "stream {stream} from leg {from_leg} to {to}: {lost_ms} ms {lost}, past the \
                     {fails_past_ms} ms a listener's loss fails at"
                )
            }
            Failure::MediaSilent { from_leg, streams, missed_ms, fails_past_ms } => {
                write!(
                    f,
                    "streams {} from leg {from_leg}, one after another: {missed_ms} ms missed, \
                     most of each, past the {fails_past_ms} ms a listener's loss fails at",
                    listed(streams)
                )
            }
            Failure::MediaNotSecured {
                leg,
                plain,
                plain_rtcp,
                unauthenticated,
                repeated,
                fails_past_ms,
            } => write!(
                f,
                "leg {leg}, whose media is SRTP, heard none of these: {plain} RTP and \
                 {plain_rtcp} RTCP packets in clear, where one fails; {unauthenticated} RTP \
                 packets that did not authenticate and {repeated} numbered as others before \
                 them, where more than {fails_past_ms} ms fail"
            ),
            Failure::MediaStillSecured { leg, packets } => write!(
                f,
                "leg {leg}, whose media is RTP, could hear none of {packets} RTP packets: they \
                 were still protected"
            ),
            Failure::MediaKeyRefused { leg, fault, detail } => {
                write!(f, "the description the system sent on leg {leg}: {fault}, {detail}")
            }
            Failure::MediaUnaccounted { stream, from_leg, outcomes } => write!(
                f,
                "stream {stream} of leg {from_leg} came out of the run with {} where a stream an \
                 endpoint was to play has one: judged, not played for a stated reason, or ended \
                 before it was due",
                outcomes_in_words(*outcomes)
            ),
            Failure::MediaHeard { stream, from_leg, to_leg, heard_ms, fails_past_ms } => write!(
                f,
                "stream {stream} from leg {from_leg}, which no one may hear, reached leg {to_leg} \
                 for {heard_ms} ms, past the {fails_past_ms} ms it fails at"
            ),
            Failure::MediaDiverted { leg, socket, packets } => write!(
                f,
                "the system sent {packets} RTP packets to {socket:?} beside leg {leg}, a stranger \
                 no description states"
            ),
            Failure::MediaLeapt { leg, field, count, first } => write!(
                f,
                "what the system sent leg {leg} leapt {count} time(s) in its {field} under one \
                 SSRC: {first}"
            ),
            Failure::MediaEventLost { stream, from_leg, event, digit, heard } => write!(
                f,
                "event {event} of stream {stream} from leg {from_leg}, digit {digit}, {}",
                heard_in_words(heard.as_ref())
            ),
            Failure::MediaEventExtra { leg, digit } => {
                write!(f, "leg {leg} heard the digit {digit}, which no one sent it")
            }
        }
    }
}

/// The indexes of `streams`, in their order.
fn listed(streams: &[usize]) -> String {
    streams.iter().map(usize::to_string).collect::<Vec<_>>().join(", ")
}

/// How many outcomes a stream has.
fn outcomes_in_words(outcomes: u64) -> String {
    match outcomes {
        0 => "no outcome".to_string(),
        n => format!("{n} outcomes"),
    }
}

/// What a digit was `heard` as.
fn heard_in_words(heard: Option<&impl std::fmt::Display>) -> String {
    match heard {
        None => "was not heard".to_string(),
        Some(other) => format!("was heard as digit {other}"),
    }
}
