/**
 * The **run verdict** as `verdict.json`, mirroring
 * `pivot_schema::bundle::verdict`: what the run decided, and — where it failed —
 * enough to diagnose it without re-running.
 *
 * Every failure names its site. Nothing is downgraded to a warning to make a run
 * pass, and a run that did not fully settle is a FAILURE, always.
 *
 * `Failure` is internally tagged on `failure`, kebab-case, with snake_case
 * payload fields. There is deliberately no catch-all variant that maps distinct
 * failures onto one bland shape, so this union carries one member per site.
 */
import * as Schema from "effect/Schema"
import { CheckClass, KnownBug } from "../check.js"
import { nullable } from "../serde.js"
import { RfcRule } from "../violation.js"

/** The run's outcome. */
export const VerdictStatus = Schema.Literals(["ok", "failed"])
export type VerdictStatus = typeof VerdictStatus.Type

const failure = <const K extends string, F extends Schema.Struct.Fields>(kind: K, fields: F) =>
  Schema.Struct({ failure: Schema.Literal(kind), ...fields })

/**
 * The structural identity of one datagram a failure names. Fields, never prose:
 * the confrontation builds its substitution probes from these, so nothing here
 * re-parses a description.
 */
export const Arrived = Schema.Union([
  Schema.Struct({ kind: Schema.Literal("request"), method: Schema.String, cseq: Schema.Int }),
  Schema.Struct({
    kind: Schema.Literal("response"),
    status: Schema.Int,
    reason: Schema.String,
    cseq_method: Schema.String,
    cseq: Schema.Int
  }),
  Schema.Struct({ kind: Schema.Literal("unreadable") })
])
export type Arrived = typeof Arrived.Type

/** What a refusing expect gated on: its discriminator, as data. */
export const GatedOn = Schema.Union([
  Schema.Struct({ kind: Schema.Literal("request"), method: Schema.String }),
  Schema.Struct({
    kind: Schema.Literal("response"),
    status: Schema.Int,
    cseq_method: Schema.optionalKey(Schema.String)
  })
])
export type GatedOn = typeof GatedOn.Type

/** The document does not compile to a plan. */
export const PlanRefused = failure("plan-refused", { detail: Schema.String })
/** An `expect` was not satisfied inside its budget. */
export const ExpectTimedOut = failure("expect-timed-out", {
  step: Schema.String,
  leg: Schema.String,
  gated_on: Schema.String,
  within_ms: Schema.Int
})
/**
 * A datagram arrived on the leg that the armed expect does not match, and no
 * background policy answers it. `reason` is the closest gate's own words.
 */
export const UnmatchedDatagram = failure("unmatched-datagram", {
  step: Schema.String,
  leg: Schema.String,
  gated_on: GatedOn,
  reason: Schema.String,
  arrived: Arrived
})
/**
 * The `100` to an INVITE the leg sent met by that transaction's final first
 * (RFC 3261 §17.2.1): the step is retired as omitted and the final goes on to
 * the step behind it. `after_ms` is the final's arrival from the INVITE's emission.
 */
export const TryingOmitted = failure("trying-omitted", {
  step: Schema.String,
  leg: Schema.String,
  arrived: Arrived,
  after_ms: Schema.Int
})
/** A datagram arrived on a leg with no armed expect at all. */
export const UnexpectedDatagram = failure("unexpected-datagram", {
  leg: Schema.String,
  arrived: Arrived,
  detail: Schema.optionalKey(Schema.String)
})
/** A datagram arrived during the settle window of a flow that had COMPLETED. */
export const DatagramAfterFlow = failure("datagram-after-flow", {
  leg: Schema.String,
  arrived: Arrived
})
/** A copy arrived over TCP or TLS of a message a connection carries once (RFC 3261 §17.1.1.2, §17.1.2.2, §17.2.1), one no step claims. */
export const CopyOverConnection = failure("copy-over-connection", {
  leg: Schema.String,
  arrived: Arrived
})
/** A non-2xx final a scripted leg sent to an INVITE drew no ACK inside Timer H (RFC 3261 §17.2.1). */
export const FinalUnacknowledged = failure("final-unacknowledged", {
  leg: Schema.String,
  status: Schema.Int,
  cseq: Schema.Int
})
/** An INVITE a scripted leg sent drew no response at all inside Timer B (RFC 3261 §17.1.1.2). */
export const InviteUnanswered = failure("invite-unanswered", {
  leg: Schema.String,
  cseq: Schema.Int
})
/** An inline or postcondition check did not hold. */
export const CheckFailed = failure("check-failed", {
  site: Schema.String,
  field: Schema.String,
  op: Schema.String,
  expected: Schema.String,
  observed: Schema.String
})
/** A `${…}` could not be resolved at the moment it was read. */
export const AccessorUnresolved = failure("accessor-unresolved", {
  site: Schema.String,
  detail: Schema.String
})
/** An emission could not be rendered or sent. */
export const SendFailed = failure("send-failed", {
  step: Schema.String,
  leg: Schema.String,
  detail: Schema.String
})
/** The run did not reach a settled state inside `timing.settle_budget_ms`. */
export const SettleTimedOut = failure("settle-timed-out", {
  budget_ms: Schema.Int,
  open: Schema.Array(Schema.String)
})
/** A background policy's settle-time count bound did not hold. */
export const BackgroundCount = failure("background-count", {
  actor: Schema.String,
  method: Schema.String,
  bound: Schema.String,
  observed: Schema.Int
})
/** The CDR expectation did not hold. */
export const CdrMismatch = failure("cdr-mismatch", {
  expected: Schema.String,
  observed: Schema.String
})
/** The flow did not finish: these nodes never completed. */
export const FlowIncomplete = failure("flow-incomplete", { pending: Schema.Array(Schema.String) })
/**
 * The document names a deviation this interpreter would have to EMIT and cannot.
 * `step` is a serde `Option` with no skip, so it rides as an explicit `null`.
 */
export const DeviationUnimplemented = failure("deviation-unimplemented", {
  deviation: Schema.String,
  kind: Schema.String,
  step: nullable(Schema.String),
  reason: Schema.String
})
/** The document holds an `inject` and the lane supplied no injector. */
export const InjectorMissing = failure("injector-missing", {
  node: Schema.String,
  action: Schema.String
})
/** The lane's injector refused or failed an `inject`, in its own words. */
export const InjectRefused = failure("inject-refused", {
  node: Schema.String,
  action: Schema.String,
  reason: Schema.String
})
/** The lane's injector did not answer an `inject` within its bound. */
export const InjectTimedOut = failure("inject-timed-out", {
  node: Schema.String,
  action: Schema.String,
  within_ms: Schema.Int
})
/** A send awaits a lane event the lane does not report (§6.7g): refused before the dial. */
export const LaneEventUnsupported = failure("lane-event-unsupported", {
  step: Schema.String,
  event: Schema.String
})
/** A send's awaited lane event did not occur inside the step's budget. */
export const LaneEventMissing = failure("lane-event-missing", {
  step: Schema.String,
  leg: Schema.String,
  event: Schema.String,
  within_ms: Schema.Int
})
/** The lane bound no number for an identity the run needs. */
export const IdentityUnbound = failure("identity-unbound", {
  site: Schema.String,
  identity: Schema.String,
  detail: Schema.String
})
/** A socket closed or errored under the run, in the transport's own words. */
export const TransportClosed = failure("transport-closed", {
  actor: Schema.String,
  detail: Schema.String
})
/** The recording could not be written — losing the run's evidence fails the run. */
export const RecordingFailed = failure("recording-failed", { detail: Schema.String })
/** The run made no progress and virtual time stopped advancing. */
export const RunStalled = failure("run-stalled", {
  phase: Schema.String,
  waiting_on: Schema.Array(Schema.String)
})
/** The run body never returned (a panic, an assertion, the RFC gate). */
export const RunUnwound = failure("run-unwound", { detail: Schema.String })
/** The document states an RFC violation the SYSTEM UNDER TEST emits, and no detector decides it yet. */
export const RfcViolationUnverified = failure("rfc-violation-unverified", {
  rule: RfcRule,
  step: Schema.String,
  emitter: Schema.String
})
/**
 * A step's retransmission ladder (§6.9) is not the one its emitter owed:
 * `declared` is what the document stated, `expected` what the ladder's pacer
 * owes — the same number on a scripted send, the RFC's rung count where the SUT
 * paced it.
 */
export const RetransmitCountMismatch = failure("retransmit-count-mismatch", {
  step: Schema.String,
  leg: Schema.String,
  declared: Schema.Int,
  expected: Schema.Int,
  observed: Schema.Int
})
/** A `cseq-override` (§11) on a message whose CSeq the stack does not choose. */
export const CseqOverrideRefused = failure("cseq-override-refused", {
  step: Schema.String,
  leg: Schema.String,
  deviation: Schema.String,
  reason: Schema.String
})
/** A `verbatim-emission` / `raw-order` step whose emission did NOT carry the stored block as held. */
export const EmissionNotPreserved = failure("emission-not-preserved", {
  step: Schema.String,
  leg: Schema.String,
  deviation: Schema.String,
  detail: Schema.String
})
/** A timer-anchored dwell the system did not measure, beyond the run's stated tolerance (§9.2). */
export const TimingOutOfTolerance = failure("timing-out-of-tolerance", {
  step: Schema.String,
  leg: Schema.String,
  declared_ms: Schema.Int,
  observed_ms: Schema.Int,
  tolerance_ms: Schema.Int
})
/** The run configuration directs a call the run does not dial. */
export const CallDirectiveUnplaced = failure("call-directive-unplaced", {
  call: Schema.String,
  detail: Schema.String
})
/** A `send` step declares `retransmits` for a message that retransmits on no timer of its own. */
export const RetransmitLadderRefused = failure("retransmit-ladder-refused", {
  step: Schema.String,
  leg: Schema.String,
  detail: Schema.String
})

/**
 * A leg claimed by arrival order in place of its position claim took an INVITE
 * whose Request-URI user is not the user the document holds for its callee
 * identity: the system dialled another party than the capture shows.
 */
export const DialledUserDiffers = failure("dialled-user-differs", {
  leg: Schema.String,
  identity: Schema.String,
  captured: Schema.String,
  dialled: Schema.String
})

/**
 * A stream an endpoint played reached its listener short of more than the
 * listener quality's failing threshold: cut at its start (`at_start`), or lost
 * after it. `stream` indexes the document's `media.streams`; `to_leg` is absent
 * where no endpoint heard it.
 */
export const MediaLost = failure("media-lost", {
  stream: Schema.Int,
  from_leg: Schema.String,
  to_leg: Schema.optionalKey(Schema.String),
  at_start: Schema.Boolean,
  lost_ms: Schema.Int,
  fails_past_ms: Schema.Int
})

/**
 * A stream an endpoint was to play came out of the run with `outcomes`
 * outcomes, where it has one: judged, not played for a stated reason, or ended
 * before it was due. `stream` indexes the document's `media.streams`.
 */
export const MediaUnaccounted = failure("media-unaccounted", {
  stream: Schema.Int,
  from_leg: Schema.String,
  outcomes: Schema.Int
})

/** A stream no listener may hear (`expect`) reached one for longer than the failing threshold. */
export const MediaHeard = failure("media-heard", {
  stream: Schema.Int,
  from_leg: Schema.String,
  to_leg: Schema.String,
  heard_ms: Schema.Int,
  fails_past_ms: Schema.Int
})

/** The system sent RTP to a stranger's socket, which no description states. */
export const MediaDiverted = failure("media-diverted", {
  leg: Schema.String,
  socket: Schema.String,
  packets: Schema.Int
})

/**
 * What the system sent a leg that states clean numbering leapt `count` times under one SSRC
 * (RFC 3550 §5.1), in its `field`, `timestamp` or `sequence`; `first` says the first leap.
 */
export const MediaLeapt = failure("media-leapt", {
  leg: Schema.String,
  field: Schema.String,
  count: Schema.Int,
  first: Schema.String
})

/** The telephone event `digit` a stream stated was not heard, or heard as `heard`. */
export const MediaEventLost = failure("media-event-lost", {
  stream: Schema.Int,
  from_leg: Schema.String,
  event: Schema.Int,
  digit: Schema.Int,
  heard: Schema.optionalKey(Schema.Int)
})

/** Leg `leg` heard the telephone event `digit`, one more than its case states were sent toward it. */
export const MediaEventExtra = failure("media-event-extra", {
  leg: Schema.String,
  digit: Schema.Int
})

/** The listener of `from_leg`'s party missed most of each of `streams`, talks said one after another: `missed_ms` in all. */
export const MediaSilent = failure("media-silent", {
  from_leg: Schema.String,
  streams: Schema.Array(Schema.Int),
  missed_ms: Schema.Int,
  fails_past_ms: Schema.Int
})

/**
 * What reached a leg whose media is SRTP and its party never heard: `plain` RTP and `plain_rtcp` RTCP
 * packets in clear, of which one fails, or `unauthenticated` RTP packets under another key than the leg's
 * descriptions state and `repeated` ones numbered as others before them, past `fails_past_ms` together.
 */
export const MediaNotSecured = failure("media-not-secured", {
  leg: Schema.String,
  plain: Schema.Int,
  plain_rtcp: Schema.Int,
  unauthenticated: Schema.Int,
  repeated: Schema.Int,
  fails_past_ms: Schema.Int
})

/** `packets` RTP packets reached a leg whose media is RTP still protected, as the SRTP of the lane's other end. */
export const MediaStillSecured = failure("media-still-secured", {
  leg: Schema.String,
  packets: Schema.Int
})

/**
 * A description of the system's on a leg states a key its sender may not, or none its party may take (RFC 4568), or
 * no stream, which the party refuses where its case does not (RFC 3264 §6).
 */
export const MediaKeyRefused = failure("media-key-refused", {
  leg: Schema.String,
  fault: Schema.String,
  detail: Schema.String
})

/** One thing that went wrong: the site and the evidence, under its own tag. */
export const Failure = Schema.Union([
  PlanRefused,
  ExpectTimedOut,
  UnmatchedDatagram,
  TryingOmitted,
  UnexpectedDatagram,
  DatagramAfterFlow,
  CopyOverConnection,
  FinalUnacknowledged,
  InviteUnanswered,
  CheckFailed,
  AccessorUnresolved,
  SendFailed,
  SettleTimedOut,
  BackgroundCount,
  CdrMismatch,
  FlowIncomplete,
  DeviationUnimplemented,
  InjectorMissing,
  InjectRefused,
  InjectTimedOut,
  LaneEventUnsupported,
  LaneEventMissing,
  IdentityUnbound,
  TransportClosed,
  RecordingFailed,
  RunStalled,
  RunUnwound,
  RfcViolationUnverified,
  RetransmitCountMismatch,
  CseqOverrideRefused,
  EmissionNotPreserved,
  TimingOutOfTolerance,
  CallDirectiveUnplaced,
  RetransmitLadderRefused,
  DialledUserDiffers,
  MediaLost,
  MediaUnaccounted,
  MediaHeard,
  MediaDiverted,
  MediaLeapt,
  MediaEventLost,
  MediaEventExtra,
  MediaSilent,
  MediaNotSecured,
  MediaStillSecured,
  MediaKeyRefused
])
export type Failure = typeof Failure.Type

/** The flow step this failure names, where it names one. */
export const failureStep = (value: Failure): string | undefined => {
  switch (value.failure) {
    case "expect-timed-out":
    case "unmatched-datagram":
    case "trying-omitted":
    case "send-failed":
    case "retransmit-count-mismatch":
    case "timing-out-of-tolerance":
    case "retransmit-ladder-refused":
    case "lane-event-unsupported":
    case "lane-event-missing":
      return value.step
    case "deviation-unimplemented":
      return value.step ?? undefined
    default:
      return undefined
  }
}

/** One RFC violation the document declares, as the verdict lists it (§11.1). */
export const ViolationNote = Schema.Struct({
  rule: RfcRule,
  step: Schema.String,
  emitter: Schema.String,
  /** Whether the run's status turns on it. False for every scripted peer, and for a `sut` entry that relays one. */
  gating: Schema.Boolean,
  /** The step of the scripted party's entry a `sut` entry carries on. */
  relays: Schema.optionalKey(Schema.String)
})
export interface ViolationNote extends Schema.Schema.Type<typeof ViolationNote> {}

/** What the generic close put on the wire for one leg (§11.2). */
export const CloseOwed = Schema.Literals(["answer", "ack", "bye", "cancel"])
export type CloseOwed = typeof CloseOwed.Type

/** One act of the generic close: what a scripted leg emitted once its script had ended. */
export const CloseAct = Schema.Struct({
  leg: Schema.String,
  owed: CloseOwed,
  sent: Schema.String
})
export interface CloseAct extends Schema.Schema.Type<typeof CloseAct> {}

/**
 * A script a run that COULD NOT GO ON ended, and the generic close that
 * terminated its call instead (§11.2).
 */
export const Abandoned = Schema.Struct({
  leg: Schema.optionalKey(Schema.String),
  step: Schema.optionalKey(Schema.String),
  pending: Schema.optionalKey(Schema.Array(Schema.String)),
  closed: Schema.optionalKey(Schema.Array(CloseAct))
})
export interface Abandoned extends Schema.Schema.Type<typeof Abandoned> {}

/**
 * One classified check that did not hold and did not gate (§9.1). The check IS
 * evaluated — a downgrade is not a skip — and its finding lands here instead of
 * in `failures`.
 */
export const Informative = Schema.Struct({
  class: CheckClass,
  finding: Failure
})
export interface Informative extends Schema.Schema.Type<typeof Informative> {}

/**
 * One check a lane's declared known bug stood down. The datagram matched and
 * the run went on; the status is computed from `failures` alone, and a run that
 * waived nothing carries none — so a reader can tell a clean match from a match
 * bought by a waiver.
 */
export const Waived = Schema.Struct({
  bug: KnownBug,
  finding: Failure
})
export interface Waived extends Schema.Schema.Type<typeof Waived> {}

/** One step's retransmission ladder, as the run counted it (§6.9). */
export const LadderSide = Schema.Literals(["send", "expect"])
export type LadderSide = typeof LadderSide.Type

export const RetransmitNote = Schema.Struct({
  step: Schema.String,
  leg: Schema.String,
  /** Which side paced the ladder: `send` is the scripted peer's, `expect` the SUT's. */
  side: LadderSide,
  declared: Schema.Int,
  observed: Schema.Int,
  /** The document's own gaps for this step (§6.9); absent where it stated none. */
  intervals_ms: Schema.optionalKey(Schema.Array(Schema.Int)),
  /** The claimed datagram to the closer that ended the ladder. */
  dwell_us: Schema.optionalKey(Schema.Int),
  /**
   * The rungs an RFC-paced ladder of this message's class puts inside the
   * window it had — the dwell, or the run itself where nothing closed it. The
   * EXPECT side only: a send ladder paced itself.
   */
  rfc_rungs: Schema.optionalKey(Schema.Int)
})
export interface RetransmitNote extends Schema.Schema.Type<typeof RetransmitNote> {}

/**
 * One request a party of an authored document sent again by its own timers
 * (§6.9): the system left it unanswered past the first of them. It gates nothing.
 */
export const RequestCopies = Schema.Struct({
  step: Schema.String,
  leg: Schema.String,
  /** The copies sent before its final, or in all where none came. */
  copies: Schema.Int
})
export interface RequestCopies extends Schema.Schema.Type<typeof RequestCopies> {}

/**
 * One timer-anchored dwell, declared against observed (§9.2). Every completed
 * `timer_linked` expect is listed: a window that hides what it swallowed is a
 * window nobody can audit.
 */
export const TimingNote = Schema.Struct({
  step: Schema.String,
  leg: Schema.String,
  declared_ms: Schema.Int,
  observed_ms: Schema.Int,
  /** Observed minus declared: negative fired early, positive fired late. */
  delta_ms: Schema.Int,
  tolerance_ms: Schema.Int
})
export interface TimingNote extends Schema.Schema.Type<typeof TimingNote> {}

/**
 * One leg claimed by arrival order in place of a `ruri-pos` claim no number
 * could bind: the Request-URI user the system dialled it at, against the user
 * the document holds for its callee identity (what the capture showed that leg
 * receive). Two users that differ also fail the run (`dialled-user-differs`).
 */
export const ArrivalClaim = Schema.Struct({
  leg: Schema.String,
  /** The callee identity the leg's attempt dials. */
  identity: Schema.String,
  /** The identity's observed user, read as a Request-URI user part reads. */
  captured: Schema.String,
  /** The Request-URI user part of the INVITE the leg took. */
  dialled: Schema.String
})
export interface ArrivalClaim extends Schema.Schema.Type<typeof ArrivalClaim> {}

/** Whether the system dialled the user the capture shows. */
export const arrivalAgrees = (claim: ArrivalClaim): boolean => claim.captured === claim.dialled

/** The run's verdict, as `verdict.json` in the run bundle. */
export const RunVerdict = Schema.Struct({
  case: Schema.String,
  lane: Schema.String,
  status: VerdictStatus,
  failures: Schema.optionalKey(Schema.Array(Failure)),
  failed_step: Schema.optionalKey(Schema.String),
  branches: Schema.optionalKey(Schema.Record(Schema.String, Schema.String)),
  completed_steps: Schema.optionalKey(Schema.Array(Schema.String)),
  released_optional: Schema.optionalKey(Schema.Array(Schema.String)),
  retired: Schema.optionalKey(Schema.Array(Schema.String)),
  rfc_violations: Schema.optionalKey(Schema.Array(ViolationNote)),
  abandoned: Schema.optionalKey(Abandoned),
  informative: Schema.optionalKey(Schema.Array(Informative)),
  waived: Schema.optionalKey(Schema.Array(Waived)),
  retransmits: Schema.optionalKey(Schema.Array(RetransmitNote)),
  /** The requests the run sent again while the system left them without a final, in the order sent. */
  request_copies: Schema.optionalKey(Schema.Array(RequestCopies)),
  timings: Schema.optionalKey(Schema.Array(TimingNote)),
  /** Every leg claimed by arrival order in place of its position claim, in the order the claims happened. */
  arrival_claims: Schema.optionalKey(Schema.Array(ArrivalClaim)),
  /** What the lane states about how it ran the case, by name; echoed, never interpreted. */
  lane_facts: Schema.optionalKey(Schema.Record(Schema.String, Schema.String))
})
export interface RunVerdict extends Schema.Schema.Type<typeof RunVerdict> {}

/** Whether the run PASSED: green, with no open failure. */
export const verdictPassed = (verdict: RunVerdict): boolean =>
  verdict.status === "ok" && (verdict.failures ?? []).length === 0
