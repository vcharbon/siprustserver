//! The Call-ID stamp that names a call's seed on the wire, and the registry of
//! what each call was drawn as.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use scenario_harness::actor::answers::Reply;
use scenario_harness::actor::{originating_role, ActorCall, GoalStep};
use sip_message::generators::InDialogMethod;

/// What one call was drawn as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    pub seed: u64,
    /// The Call-ID the call's INVITE carries: the stamp, or the one the
    /// scenario stated.
    pub call_id: String,
    /// The draw in one line: the shape's choices, then the perturbations.
    pub desc: String,
    /// The non-2xx finals its in-dialog requests may meet: a refusal a party
    /// was drawn to give, met by its peer's requests; `487` to a request a
    /// party holds when a BYE crosses it (RFC 3261 §15.1.2); `491` to a
    /// renegotiation of either side still refused once its retries ran out
    /// while a party held an ACK or an answer (§14.1); and, to the INFO that
    /// asks for it, `420` for an extension no party implements, of its UAS
    /// (§8.2.2.3) or of a proxy (§16.3), and `415` for a body its UAS cannot
    /// process (§21.4.13); to an INFO the caller sends before the answer
    /// ([`GoalStep::EarlyInfo`]), `500`: its peer may have nobody to relay it
    /// to yet (§21.5.1).
    pub refusals: Vec<Refusal>,
    /// The in-dialog requests no party answers, one entry each: the PRACK a
    /// callee was drawn to leave so, which ends at its asker's Timer F
    /// (RFC 3261 §17.1.2.2).
    pub unanswered: Vec<Unanswered>,
    /// The bound the caller's final to its INVITE arrives within, counted
    /// from the INVITE, when the draw states one ([`seal_bounded`]).
    pub final_within: Option<std::time::Duration>,
}

impl Drawn {
    /// Whether the draw asks for a final of `code` to an in-dialog request of
    /// `method` with a body of digest `body`, sent by the caller (`caller`)
    /// or by a callee leg ([`Drawn::refusals`]).
    pub fn refuses(&self, caller: bool, method: &str, code: u16, body: Option<u64>) -> bool {
        self.refusals.iter().any(|(requester, m, c, of)| {
            requester.is(caller) && *m == method && *c == code && (of.is_none() || *of == body)
        })
    }
}

/// One final a draw asks for, `(requester, method, code, body)`: `body`, the
/// digest of the one request's body it answers ([`sip_message::body_digest`]),
/// as the call record names it; `None` answers any of them.
pub type Refusal = (Requester, &'static str, u16, Option<u64>);

/// One request a draw leaves unanswered, `(requester, method)`.
pub type Unanswered = (Requester, &'static str);

/// Whose in-dialog request a draw refuses or leaves unanswered.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Requester {
    /// The originating party's: its record failures name no leg.
    Caller,
    /// A callee leg's: its record failures name the leg.
    Callee,
    Either,
}

impl Requester {
    /// Whether a request of the caller's (`caller`), else of a callee leg's, is
    /// one of this side.
    pub fn is(self, caller: bool) -> bool {
        match self {
            Requester::Caller => caller,
            Requester::Callee => !caller,
            Requester::Either => true,
        }
    }
}

/// The requests `call`'s draw leaves unanswered ([`Drawn::unanswered`]).
fn unanswered(call: &ActorCall) -> Vec<Unanswered> {
    let caller = originating_role(&call.actors);
    let silent = call.actors.iter().filter(|a| a.answers.prack == Reply::Never);
    let asker = |role| if role == caller { Requester::Callee } else { Requester::Caller };
    silent.map(|a| (asker(a.role), "PRACK")).collect()
}

/// The in-dialog finals `call`'s draw asks for ([`Drawn::refusals`]).
pub(crate) fn refusals(call: &ActorCall) -> Vec<Refusal> {
    let caller = originating_role(&call.actors);
    let mut out = Vec::new();
    for a in &call.actors {
        let (own, peer) = if a.role == caller {
            (Requester::Caller, Requester::Callee)
        } else {
            (Requester::Callee, Requester::Caller)
        };
        for step in a.goals.iter().map(|g| &g.step) {
            if let GoalStep::EarlyInfo { body, .. } = step {
                out.push((own, "INFO", 500, sip_message::body_digest(body)));
            }
            let GoalStep::InDialog { method: InDialogMethod::Info, body, headers, .. } = step
            else {
                continue;
            };
            let body = body.as_deref().and_then(sip_message::body_digest);
            if headers.iter().any(|(_, v)| v == crate::payload::UNKNOWN_EXTENSION) {
                out.push((own, "INFO", 420, body));
            }
            if unprocessable(step) {
                out.push((own, "INFO", 415, body));
            }
        }
        let mut holds = !a.delayed.is_empty();
        for (method, answer) in [("INVITE", a.answers.reinvite), ("UPDATE", a.answers.update)] {
            out.extend(answer.refuse.map(|code| (peer, method, code, None)));
            if !answer.hold.is_zero() {
                out.push((peer, method, 487, None));
                holds = true;
            }
        }
        if holds {
            out.extend([
                (Requester::Either, "INVITE", 491, None),
                (Requester::Either, "UPDATE", 491, None),
            ]);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The draw's token stating the bound on the caller's final, before its ms.
pub const FINAL_BOUND: &str = "final<=";

/// The prefix of a stamped Call-ID; the seed's 16 hex digits follow it.
pub const STAMP_PREFIX: &str = "fz-";

/// Unique per process, so a replayed seed never reuses a Call-ID.
fn run_nonce() -> u32 {
    static N: OnceLock<u32> = OnceLock::new();
    *N.get_or_init(|| {
        std::process::id()
            ^ (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0))
    })
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The process's draws, by call token.
pub fn drawn() -> &'static Mutex<BTreeMap<String, Drawn>> {
    static D: OnceLock<Mutex<BTreeMap<String, Drawn>>> = OnceLock::new();
    D.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The registry's draws, by call token, leaving it empty: a run takes its own
/// draws, none of an earlier run's.
pub fn take_drawn() -> BTreeMap<String, Drawn> {
    std::mem::take(&mut *drawn().lock().unwrap_or_else(PoisonError::into_inner))
}

/// Stamp `seed` into the Call-ID of every INVITE of `call` that states none
/// (`fz-<seed>-<seq>-<nonce>@fuzz.invalid`, unique in the process), and record
/// the call of `token` as drawn `desc`; with `log`, the draw is also one
/// `FUZZ-DRAW <call-id user> seed=… <desc>` line on stderr. An INVITE that
/// states its own Call-ID keeps it, and the log names it.
pub fn seal(call: &mut ActorCall, seed: u64, token: &str, desc: String, log: bool) {
    seal_bounded(call, seed, token, desc, log, None);
}

/// [`seal`], the caller's final to the call's INVITE bound to `final_within`
/// of it when stated: the draw ends in `final<=<ms>ms`, which a judge reading
/// only the `FUZZ-DRAW` line finds there too.
pub fn seal_bounded(
    call: &mut ActorCall,
    seed: u64,
    token: &str,
    desc: String,
    log: bool,
    final_within: Option<std::time::Duration>,
) {
    let desc = match final_within {
        Some(b) => format!("{desc} {FINAL_BOUND}{}ms", b.as_millis()),
        None => desc,
    };
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let unique = format!("{STAMP_PREFIX}{seed:016x}-{n}-{}@fuzz.invalid", run_nonce());
    let used = state_call_id(call, &unique);
    if log {
        let id = used.split('@').next().unwrap_or(&used);
        eprintln!("FUZZ-DRAW {id} seed={seed:#018x} {desc}");
    }
    let (refusals, unanswered) = (refusals(call), unanswered(call));
    let draw = Drawn { seed, call_id: used, desc, refusals, unanswered, final_within };
    drawn().lock().unwrap_or_else(PoisonError::into_inner).insert(token.to_string(), draw);
}

/// The Call-ID of the call of `seed` on every replay: `fz-<seed>@fuzz.invalid`.
pub(crate) fn replayed_call_id(seed: u64) -> String {
    format!("{STAMP_PREFIX}{seed:016x}@fuzz.invalid")
}

/// State on every INVITE of `call` that states no Call-ID the one before it
/// carries, `call_id` on the first; the last one's Call-ID, `call_id` when
/// the call sends no INVITE.
pub(crate) fn state_call_id(call: &mut ActorCall, call_id: &str) -> String {
    let mut used = call_id.to_string();
    for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
        if let GoalStep::Invite { plan: Some(plan), .. } = &mut g.step {
            used.clone_from(plan.call_id.get_or_insert(used.clone()));
        }
    }
    used
}

/// Whether `step` is an in-dialog request whose body the peer's UA refuses
/// 415 ([`scenario_harness::actor::media_types::refusal`]).
fn unprocessable(step: &GoalStep) -> bool {
    let GoalStep::InDialog { content_type: Some(ct), body, headers, .. } = step else {
        return false;
    };
    let named =
        |name: &'static str| headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name));
    let disposition = named("Content-Disposition").next().map(|(_, v)| v.as_str());
    let codings = named("Content-Encoding").flat_map(|(_, v)| v.split(','));
    let body = body.as_deref().unwrap_or_default();
    scenario_harness::actor::media_types::refusal(ct, disposition, codings, body).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(content_type: &str, body: &[u8], headers: &[(&str, &str)]) -> GoalStep {
        GoalStep::InDialog {
            method: sip_message::generators::InDialogMethod::Info,
            content_type: Some(content_type.into()),
            body: Some(body.to_vec()),
            headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn a_body_the_peer_cannot_process_is_owed_its_415() {
        use scenario_harness::actor::media_types::{UNSUPPORTED_ENCODING, UNSUPPORTED_TYPE};
        assert!(unprocessable(&info(
            "text/plain",
            b"x",
            &[("Content-Encoding", UNSUPPORTED_ENCODING)]
        )));
        assert!(unprocessable(&info(UNSUPPORTED_TYPE, b"\x00", &[])));
        let optional = [("Content-Disposition", "render;handling=optional")];
        assert!(!unprocessable(&info(UNSUPPORTED_TYPE, b"\x00", &optional)));
        assert!(!unprocessable(&info("text/plain", b"x", &[("Content-Language", "fr")])));
    }
}
