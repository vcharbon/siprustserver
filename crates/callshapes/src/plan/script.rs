//! The in-dialog sequences a party drives on its current dialog.

use std::net::SocketAddr;
use std::time::Duration;

use scenario_harness::actor::{
    Barrier, CodecChange, Disposition, Feed, Goal, GoalStep, Reoffer, SessionChange, Stance,
    StateInner, SUBFLOW_EARLY,
};
use scenario_harness::realcall::CallEnv;
use sip_message::generators::InDialogMethod;

use super::barriers::{answered, finalled, renegs_reached};
use super::{probe, Build, Party, ShapePlan};

/// A deliberate in-dialog sequence a party drives on the CURRENT dialog (the
/// caller's through [`Stage::Script`](super::Stage::Script), the callee's through
/// [`Stage::Callee`](super::Stage::Callee)).
#[derive(Debug, Clone, Copy)]
pub enum Script {
    /// `n` sequential delayed-offer re-INVITE renegotiations (each guarded on
    /// the previous one completing; each dwells `reinvite_gap`). Replaces the
    /// gate with `reinvited`.
    Reinvite { n: u32 },
    /// One in-dialog UPDATE (RFC 3311) renegotiation (its 200 completes it —
    /// no ACK). Replaces the gate with `updated`.
    UpdatePostConnect,
    /// EARLY UPDATE (C5, RFC 3311 §5.1): the caller renegotiates media on the
    /// reliable establishment's EARLY dialog — after the PRACK, before the final
    /// 200. REQUIRES a reliable early dialog (`Establishment::Reliable`); the
    /// callee is upgraded to hold its INVITE 200 until the UPDATE is answered.
    /// `validate()` rejects it on any other establishment. Gate unchanged (the
    /// call still confirms via the establishment's `established` gate).
    UpdateEarly,
    /// ONE in-dialog OPTIONS keepalive ping, whose final the reactor observes.
    /// Replaces the gate with `pinged`, so what follows never overtakes a ping
    /// still being resent (RFC 3261 §17.1.2.2).
    KeepaliveOnce,
    /// OPTIONS keepalive pings every `options_cadence` until `options_hold`
    /// elapses (both env knobs). Gate unchanged; the goal cursor advances only
    /// after the hold, so a following teardown is naturally held back.
    KeepaliveLoop,
    /// The party puts the session on hold as `stance` by `by`, then, once
    /// that is answered, resumes it the same way (RFC 3264 §8.4). Replaces
    /// the gate with `resumed`.
    Hold { stance: Stance, by: Reoffer },
    /// The party adds a video stream to the session by `by`, then, once that
    /// is answered, takes it down the same way (RFC 3264 §8.1, §8.2).
    /// Replaces the gate with `video-removed`.
    Video { by: Reoffer },
    /// The party changes its audio codecs by `change` by `by`, then, once
    /// that is answered, restores the ones it started with the same way (RFC
    /// 3264 §8.3.2). Replaces the gate with `codecs-restored`.
    Codecs { change: CodecChange, by: Reoffer },
    /// The party changes its audio codecs by `change` by `by` and keeps them
    /// for the rest of the call. Replaces the gate with `codecs-changed`.
    CodecsKept { change: CodecChange, by: Reoffer },
    /// `after` a dwell the party re-INVITEs to take its media at `to` for the
    /// rest of the call (RFC 3264 §8.3.1); where `held`, it puts the session on
    /// hold first, every stream inactive, and the move resumes it. The peer
    /// refuses the move, and no re-INVITE before it, with `refused`. Replaces
    /// the gate with `moved`, which a refused move meets too.
    Move { to: SocketAddr, after: Duration, held: bool, refused: Option<u16> },
    /// The party asks its peer to call `refer_to` (RFC 3515), which the peer
    /// refuses: the call goes on as it was. Replaces the gate with
    /// `transfer-refused`.
    ReferRefused { refer_to: &'static str },
    /// ONE in-dialog OPTIONS probe whose final the reactor observes: the
    /// peer's own 2xx, echoing the probe's mark
    /// ([`PROBE_HEADER`](scenario_harness::actor::PROBE_HEADER)), or the
    /// sender fails. Replaces the gate with `pinged`.
    Ping,
    /// ONE bodiless in-dialog INFO (RFC 6086), which a compliant peer
    /// accepts: replaces the gate with `informed`, its 2xx, so a refusal
    /// leaves the call unfinished.
    Info,
}

impl ShapePlan {
    /// Compile `script`, driven by `by`, into `b`'s goals and gate.
    ///
    /// `Reinvite { n }` serializes N delayed-offer re-INVITE cycles: cycle 0
    /// fires on the incoming gate, cycle `i` once the leg completed `i`
    /// renegotiations past the ones before this script, so no two re-INVITEs
    /// are ever in flight to glare into a 491.
    ///
    /// `UpdateEarly` (RFC 3311 §5.1) has the caller UPDATE the reliable early
    /// dialog once it is Early, with bob holding its INVITE 200 until the UPDATE
    /// completes; the gate stays `established`.
    pub(super) fn compile_script(
        &self,
        env: &CallEnv<'_>,
        b: &mut Build,
        script: &Script,
        by: Party,
    ) {
        let role = b.role(by);
        let caller = by == Party::Caller;
        match *script {
            Script::Reinvite { n } => {
                let base = b.add_renegs(role, 0);
                for i in 0..n {
                    let guard = if i == 0 {
                        b.gate.clone()
                    } else {
                        renegs_reached("reinvited", role, base + i)
                    };
                    let goal = Goal::new(guard, GoalStep::Reinvite).after(env.reinvite_gap);
                    b.goals_mut(role).push(goal);
                }
                if caller {
                    b.caller_feed.on_reinvite_ok =
                        Feed::new(Some("time_to_reinvite_200"), Some("reinvited"));
                }
                b.gate = renegs_reached("reinvited", role, b.add_renegs(role, n));
            }
            Script::UpdatePostConnect => {
                let goal = Goal::new(b.gate.clone(), GoalStep::Update).after(env.reinvite_gap);
                b.goals_mut(role).push(goal);
                if caller {
                    b.caller_feed.on_update_ok =
                        Feed::new(Some("time_to_update_200"), Some("updated"));
                }
                b.gate = renegs_reached("updated", role, b.add_renegs(role, 1));
            }
            Script::UpdateEarly => {
                let early = |s: &StateInner| s.leg("alice").subflow(SUBFLOW_EARLY).is_some();
                b.caller_goals
                    .push(Goal::new(Barrier::pred("early", early), GoalStep::UpdateEarly));
                b.caller_feed.on_update_ok = Feed::new(Some("time_to_update_200"), Some("updated"));
                b.callee_mut("bob").disposition = Disposition::ReliableAnswerEarlyUpdate;
                b.add_renegs("alice", 1);
            }
            Script::KeepaliveOnce => {
                let goal = Goal::new(b.gate.clone(), GoalStep::Options);
                b.goals_mut(role).push(goal);
                if caller {
                    b.caller_feed.on_options_ok =
                        Feed::new(Some("time_to_options_200"), Some("keepalive_ack"));
                }
                b.gate = finalled("pinged", role, "OPTIONS", b.add_ping(role));
            }
            Script::KeepaliveLoop => {
                let step =
                    GoalStep::EveryOptions { cadence: env.options_cadence, hold: env.options_hold };
                let goal = Goal::new(b.gate.clone(), step);
                b.goals_mut(role).push(goal);
                if caller {
                    b.caller_feed.on_options_ok =
                        Feed::new(Some("time_to_options_200"), Some("keepalive_ack"));
                }
            }
            Script::Hold { stance, by } => {
                let held = GoalStep::Reoffer { change: SessionChange::Hold(stance), by };
                let resume = GoalStep::Reoffer { change: SessionChange::Hold(Stance::Active), by };
                b.and_back(role, env, held, resume, ["held", "resumed"]);
            }
            Script::Video { by } => {
                let add = GoalStep::Reoffer { change: SessionChange::Stream { add: true }, by };
                let remove = GoalStep::Reoffer { change: SessionChange::Stream { add: false }, by };
                b.and_back(role, env, add, remove, ["video-added", "video-removed"]);
            }
            Script::Codecs { change, by } => {
                let restore =
                    GoalStep::Reoffer { change: SessionChange::Codecs(CodecChange::Restore), by };
                let names = ["codecs-changed", "codecs-restored"];
                let changed = GoalStep::Reoffer { change: SessionChange::Codecs(change), by };
                b.and_back(role, env, changed, restore, names);
            }
            Script::CodecsKept { change, by } => {
                let step = GoalStep::Reoffer { change: SessionChange::Codecs(change), by };
                let goal = Goal::new(b.gate.clone(), step).after(env.reinvite_gap);
                b.goals_mut(role).push(goal);
                b.gate = renegs_reached("codecs-changed", role, b.add_renegs(role, 1));
            }
            Script::Move { to, after, held, refused } => {
                let by = Reoffer::Reinvite;
                let step = GoalStep::Reoffer { change: SessionChange::Move(to), by };
                let gate = b.gate.clone();
                let gate = if held {
                    let change = SessionChange::Hold(Stance::Inactive);
                    let hold = Goal::new(gate, GoalStep::Reoffer { change, by }).after(after);
                    b.goals_mut(role).push(hold);
                    renegs_reached("held", role, b.add_renegs(role, 1))
                } else {
                    gate
                };
                if let Some(status) = refused {
                    let peer = b.role(if caller { Party::Callee } else { Party::Caller });
                    let refuse = Goal::new(gate.clone(), GoalStep::RefuseReinvites(status));
                    b.goals_mut(peer).push(refuse);
                }
                let dwell = if held { env.reinvite_gap } else { after };
                b.goals_mut(role).push(Goal::new(gate, step).after(dwell));
                b.gate = renegs_reached("moved", role, b.add_renegs(role, 1));
            }
            Script::ReferRefused { refer_to } => {
                let refer_to = refer_to.to_owned();
                let step = GoalStep::Refer { refer_to, authorization: None, referred_by: None };
                let goal = Goal::new(b.gate.clone(), step).after(env.reinvite_gap);
                b.goals_mut(role).push(goal);
                b.gate = finalled("transfer-refused", role, "REFER", 1);
            }
            Script::Ping => {
                let n = b.add_ping(role);
                let goal = Goal::new(b.gate.clone(), probe::probe(role, n)).after(env.reinvite_gap);
                b.goals_mut(role).push(goal);
                b.gate = finalled("pinged", role, "OPTIONS", n);
            }
            Script::Info => {
                let info = |g: &Goal| {
                    matches!(g.step, GoalStep::InDialog { method: InDialogMethod::Info, .. })
                };
                let sent = b.goals_mut(role).iter().filter(|g| info(g)).count();
                let n = u32::try_from(sent).unwrap_or(u32::MAX).saturating_add(1);
                let step = GoalStep::InDialog {
                    method: InDialogMethod::Info,
                    content_type: None,
                    body: None,
                    headers: Vec::new(),
                };
                let goal = Goal::new(b.gate.clone(), step).after(env.reinvite_gap);
                b.goals_mut(role).push(goal);
                b.gate = answered("informed", role, "INFO", n);
            }
        }
    }
}
