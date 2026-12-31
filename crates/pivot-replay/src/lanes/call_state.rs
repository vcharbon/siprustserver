//! How the calls of a running cell stand as their callers see them, read off
//! the recording of each call's caller leg as it is made. The batch states
//! each change on its lines (`crate::batch`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use pivot_interpreter::{Dir, LegTap};
use pivot_schema::PivotV3;
use serde::Serialize;
use sip_message::sniff;

/// How far a call has come, the state of a cell of several calls being the
/// greatest of theirs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CallState {
    /// A failure final, or a BYE either way of the dialog answered first.
    Over,
    /// A provisional above 100 to the initial INVITE.
    Ringing,
    /// A 2xx to the initial INVITE.
    Up,
}

/// What is told each new state of a cell's calls, on the cell's own thread.
pub type OnCallState = Arc<dyn Fn(CallState) + Send + Sync>;

/// One call, off its caller's leg.
#[derive(Default)]
struct Caller {
    /// The CSeq number of the initial INVITE that awaits its final.
    dialling: Option<u32>,
    state: Option<CallState>,
    /// The callee's tag of the dialog answered first: the BYE of an extra fork
    /// that the caller lets go leaves the call up (RFC 3261 §13.2.2.4).
    callee_tag: String,
}

impl Caller {
    fn datagram(&mut self, dir: Dir, wire: &[u8]) {
        match sniff::req_method(wire).as_deref() {
            Some("INVITE") if dir == Dir::Out && sniff::to_tag(wire).is_empty() => {
                self.dialling = sniff::cseq_number(wire);
            }
            Some("BYE")
                if self.state == Some(CallState::Up)
                    && callee_tag_of(dir, wire) == self.callee_tag =>
            {
                self.state = Some(CallState::Over);
            }
            Some(_) => {}
            None if dir == Dir::In => self.answered(wire),
            None => {}
        }
    }

    fn answered(&mut self, wire: &[u8]) {
        let to_the_dial = self.dialling.is_some()
            && self.dialling == sniff::cseq_number(wire)
            && sniff::cseq_method_token(wire).as_deref() == Some("INVITE");
        let Some(status) = sniff::resp_status(wire).filter(|_| to_the_dial) else { return };
        match status {
            0..=100 => return,
            101..=199 => self.state = Some(CallState::Ringing),
            200..=299 => {
                self.state = Some(CallState::Up);
                self.callee_tag = sniff::to_tag(wire);
            }
            _ => self.state = Some(CallState::Over),
        }
        if status >= 200 {
            self.dialling = None;
        }
    }
}

/// The callee's tag in a request on the caller's leg.
fn callee_tag_of(dir: Dir, request: &[u8]) -> String {
    match dir {
        Dir::Out => sniff::to_tag(request),
        Dir::In => sniff::from_tag(request),
    }
}

struct Calls {
    callers: BTreeMap<String, Caller>,
    told: Option<CallState>,
}

/// The tap that tells each change of a cell's state, once.
pub struct CallStates {
    calls: Mutex<Calls>,
    tell: OnCallState,
}

impl CallStates {
    /// The calls `document` places, none begun; `tell` hears of each change.
    pub fn of(document: &PivotV3, tell: OnCallState) -> Self {
        let callers =
            document.calls.iter().map(|call| (call.caller_leg.clone(), Caller::default()));
        CallStates { calls: Mutex::new(Calls { callers: callers.collect(), told: None }), tell }
    }
}

impl LegTap for CallStates {
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]) {
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(caller) = calls.callers.get_mut(leg) else { return };
        caller.datagram(dir, wire);
        let state = calls.callers.values().filter_map(|caller| caller.state).max();
        if state != calls.told {
            calls.told = state;
            state.into_iter().for_each(|state| (self.tell)(state));
        }
    }

    fn step(&self, _leg: &str, _step: &str) {}
}

/// Every tap of `taps` told in turn, as the one a run takes; none where none is.
pub fn all(taps: impl IntoIterator<Item = Option<Arc<dyn LegTap>>>) -> Option<Arc<dyn LegTap>> {
    let taps: Vec<_> = taps.into_iter().flatten().collect();
    (!taps.is_empty()).then(|| Arc::new(All(taps)) as Arc<dyn LegTap>)
}

struct All(Vec<Arc<dyn LegTap>>);

impl LegTap for All {
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]) {
        self.0.iter().for_each(|tap| tap.datagram(leg, dir, wire));
    }

    fn step(&self, leg: &str, step: &str) {
        self.0.iter().for_each(|tap| tap.step(leg, step));
    }
}

#[cfg(test)]
#[path = "call_state_tests.rs"]
mod tests;
