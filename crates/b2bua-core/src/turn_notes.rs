//! [`TurnNotes`]: what a turn reports instead of acting on it (ADR-0052 §4):
//! the trace facts of a sampled call, the counts it owes the metrics, and the
//! defects it met. The shell drains them as the turn's core call returns.

use b2bua_sdk::config::Cap;
use call::Call;

use crate::rule_chain::message_cap::{Window, WindowCap};

/// Whether this call is traced. The ONE guard every trace fact and emission
/// site uses (ADR-0026).
#[inline]
pub fn sampled(call: &Call) -> bool {
    call.sampled == Some(true)
}

/// One fact of a traced call's story (ADR-0026): its kind, the instant it
/// happened, and what happened in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceFact {
    pub kind: &'static str,
    pub at_ms: i64,
    pub detail: String,
}

/// An owed PRACK names a leg the call does not hold.
pub const PRACK_HAS_A_LEG: &str = "prack-has-a-leg";
/// An owed PRACK names a dialog its leg does not hold.
pub const PRACK_HAS_A_DIALOG: &str = "prack-has-a-dialog";
/// A machine-bound rule moved its own cursor along an edge it does not
/// declare (ADR-0016 X1).
pub const UNDECLARED_TRANSITION: &str = "rule-declares-its-transitions";
/// A machine-bound rule emitted a side effect it does not declare (ADR-0016 X9).
pub const UNDECLARED_EFFECT: &str = "rule-declares-its-effects";
/// A lifecycle handler took an action outside call ext, its own cursor and
/// its own timers; the action is dropped.
pub const LIFECYCLE_OUT_OF_SCOPE: &str = "lifecycle-handler-keeps-its-scope";
/// The call's record does not rebuild the caller's INVITE a step read
/// (ADR-0052 §11): the turn's call is unrecoverable.
pub const CALLER_INVITE_REBUILDS: &str = "caller-invite-rebuilds";
/// A call reached `Terminated` with no termination record naming its cause.
pub const TERMINATION_RECORDED: &str = "terminal-call-records-its-termination";
/// A `Keepalive` was armed beyond one keepalive interval; it is held to one.
pub const KEEPALIVE_WITHIN_CADENCE: &str = "keepalive-armed-within-one-cadence";
/// A timer was armed or snoozed past
/// [`MAX_DELAY_MS`](b2bua_sdk::timer_delay::MAX_DELAY_MS); it is armed at the
/// maximum.
pub const DELAY_WITHIN_MAXIMUM: &str = "timer-armed-within-the-maximum-delay";
/// The leg an in-dialog request was being built for left the record while
/// it was built; the request is not sent.
pub const REQUEST_KEEPS_ITS_LEG: &str = "request-keeps-its-leg";
/// Text stated from outside the stack did not fit its place on the wire and
/// was left out of the message, or entries by message kind did not fit the
/// call and were left out of its record
/// ([`crate::effects::BufferedObservabilityEffect::StatedTextSkipped`]).
pub const STATED_TEXT_FITS: &str = "stated-text-fits-its-position";
/// A step read a stored image of the call back and it did not read: a stack
/// defect or a damaged replication frame ([`sip_message::read_stored`]). The
/// step does nothing; the call goes on.
pub const STORED_IMAGE_READS: &str = "stored-image-reads";

/// A rule armed a timer type only the framework arms (`Rung`,
/// `NotifyAnswerCap`, `HeldAnswer`, `ReinviteRetry`); the arm is dropped
/// (ADR-0057 §1).
pub const FRAMEWORK_TIMER: &str = "framework-arms-its-own-timers";

/// An INVITE this stack would originate or relay on a dialog while another
/// INVITE transaction is in progress on it, in either direction (RFC 3261
/// §14.1); the INVITE is not sent.
pub const ONE_INVITE_PER_DIALOG: &str = "one-invite-in-progress-per-dialog";

/// A rule asked `SendRequestToLeg` for a method it does not send: one whose
/// request rides a record of its own (a NOTIFY its subscription, a PRACK its
/// reliable provisional, a REFER the subscription it creates), or no in-dialog
/// method; the request is not sent.
pub const REQUEST_TO_LEG_METHOD: &str = "request-to-leg-names-a-method-it-sends";
/// A turn commits the call whose lock it holds.
pub const LANDS_UNDER_ITS_LOCK: &str = "a-call-lands-under-its-own-lock";

/// Every defect a turn reports, by name.
pub const DEFECTS: [&str; 16] = [
    PRACK_HAS_A_LEG,
    PRACK_HAS_A_DIALOG,
    UNDECLARED_TRANSITION,
    UNDECLARED_EFFECT,
    LIFECYCLE_OUT_OF_SCOPE,
    CALLER_INVITE_REBUILDS,
    TERMINATION_RECORDED,
    KEEPALIVE_WITHIN_CADENCE,
    DELAY_WITHIN_MAXIMUM,
    REQUEST_KEEPS_ITS_LEG,
    STATED_TEXT_FITS,
    STORED_IMAGE_READS,
    FRAMEWORK_TIMER,
    ONE_INVITE_PER_DIALOG,
    REQUEST_TO_LEG_METHOD,
    LANDS_UNDER_ITS_LOCK,
];

/// A defect a turn met mid-way: a step that found the record unable to carry
/// what it must do, or a rule acting outside what it declared. The call is the
/// record the step read.
#[derive(Debug, Clone)]
pub struct Defect {
    pub name: &'static str,
    pub detail: String,
    pub call: Box<Call>,
}

/// What a turn has reported and the shell has not drained yet.
#[derive(Clone, Debug, Default)]
pub struct TurnNotes {
    trace: Vec<TraceFact>,
    repeat_give_ups: Vec<&'static str>,
    copies_past_schedule: Vec<&'static str>,
    runaways: Vec<WindowCap>,
    closed_window: Option<Window>,
    caps_near: Vec<Cap>,
    cap_readings: CapReadings,
    defects: Vec<Defect>,
}

/// What a landed turn left its call holding against each cap, the largest
/// reading of each: the measurement the caps' defaults are set from
/// (ADR-0057 §9). A cap on what grows with a call's age is also read per
/// started hour of the call's granted duration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapReadings {
    values: [u64; Cap::ALL.len()],
    per_hour: [u64; Cap::ALL.len()],
}

impl CapReadings {
    /// Raise `cap`'s slot of `slots` to `value`.
    fn raise(slots: &mut [u64; Cap::ALL.len()], cap: Cap, value: u64) {
        if let Some(slot) = slots.get_mut(cap.index()) {
            *slot = (*slot).max(value);
        }
    }

    /// Each cap read, with its reading and its reading per started hour
    /// (`0`: none taken).
    pub fn iter(&self) -> impl Iterator<Item = (Cap, u64, u64)> + '_ {
        Cap::ALL
            .into_iter()
            .zip(self.values.iter().zip(self.per_hour.iter()))
            .map(|(cap, (value, per_hour))| (cap, *value, *per_hour))
    }
}

impl TurnNotes {
    /// A trace fact of `call` of `kind` at `at_ms`, `detail` rendered only for
    /// a sampled call: an unsampled call builds nothing.
    pub fn trace(
        &mut self,
        call: &Call,
        kind: &'static str,
        at_ms: i64,
        detail: impl FnOnce() -> String,
    ) {
        if sampled(call) {
            self.trace.push(TraceFact { kind, at_ms, detail: detail() });
        }
    }

    /// A dialog-level ladder of obligation `kind` ran to its give-up.
    pub fn repeat_give_up(&mut self, kind: &'static str) {
        self.repeat_give_ups.push(kind);
    }

    /// A copy of an INVITE final of `kind` ([`crate::copy_schedule::kind`])
    /// arrived past the re-sends a compliant answerer makes (RFC 3261
    /// §13.3.1.4, §17.2.1), within T1 of the last re-ACK, and draws no re-ACK.
    pub fn copy_past_schedule(&mut self, kind: &'static str) {
        self.copies_past_schedule.push(kind);
    }

    /// The call was torn down past `cap`.
    pub fn runaway(&mut self, cap: WindowCap) {
        self.runaways.push(cap);
    }

    /// The turn's keepalive fire closed `window`.
    pub fn window_closed(&mut self, window: Window) {
        self.closed_window = Some(window);
    }

    /// The turn grew the collection `cap` bounds across half its cap.
    pub fn cap_near(&mut self, cap: Cap) {
        self.caps_near.push(cap);
    }

    /// The turn landed leaving `value` against `cap`.
    pub fn cap_reading(&mut self, cap: Cap, value: u64) {
        CapReadings::raise(&mut self.cap_readings.values, cap, value);
    }

    /// The turn landed leaving `value` per started hour of the call's
    /// granted duration against `cap`.
    pub fn cap_reading_per_hour(&mut self, cap: Cap, value: u64) {
        CapReadings::raise(&mut self.cap_readings.per_hour, cap, value);
    }

    /// The defect `name`, with `detail`, met on `call`.
    pub fn defect(&mut self, name: &'static str, detail: String, call: &Call) {
        self.defects.push(Defect { name, detail, call: Box::new(call.clone()) });
    }

    /// Everything reported so far, leaving nothing behind.
    pub fn take(&mut self) -> TurnNotes {
        std::mem::take(self)
    }

    /// The trace facts, in the order the turn met them.
    pub fn trace_facts(&self) -> &[TraceFact] {
        &self.trace
    }

    /// The obligation kinds of the ladders that gave up, one per give-up.
    pub fn repeat_give_ups(&self) -> &[&'static str] {
        &self.repeat_give_ups
    }

    /// The kind of each copy of an INVITE final that arrived past a compliant
    /// answerer's re-sends, one per copy.
    pub fn copies_past_schedule(&self) -> &[&'static str] {
        &self.copies_past_schedule
    }

    /// The limit of its window each runaway call was torn down past.
    pub fn runaways(&self) -> &[WindowCap] {
        &self.runaways
    }

    /// The window the turn's keepalive fire closed.
    pub fn closed_window(&self) -> Option<Window> {
        self.closed_window
    }

    /// The caps whose half the turn crossed, one per crossing.
    pub fn caps_near(&self) -> &[Cap] {
        &self.caps_near
    }

    /// What the turn left its call holding against each cap.
    pub fn cap_readings(&self) -> &CapReadings {
        &self.cap_readings
    }

    /// The defects, in the order the turn met them.
    pub fn defects(&self) -> &[Defect] {
        &self.defects
    }

    /// Whether the turn met a record that does not rebuild its caller's
    /// INVITE ([`CALLER_INVITE_REBUILDS`]): the shell drops the turn's result
    /// and discharges the call silently.
    pub fn unrecoverable(&self) -> bool {
        self.defects.iter().any(|d| d.name == CALLER_INVITE_REBUILDS)
    }
}
