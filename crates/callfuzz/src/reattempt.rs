//! Re-attempts: once its call ended, the caller sends its INVITE again on the
//! call's Call-ID as a new transaction, under a new top-Via branch, the same
//! CSeq or another and the same From tag or a new one (RFC 3261 §8.1.3.5,
//! §8.2.2.2). Its call ends on a final the callee relays, on one the system
//! answers itself (a `Require` it does not support, §8.2.2.3), on the 487 a
//! CANCEL draws (§9.1), or by a BYE. Early, the system may still hold the
//! first call's identity: any final is owed, or a new call. Late, past every
//! window in which it may, the re-attempt is a new call the callee answers
//! ([`scenario_harness::actor::Reattempt`]).

use std::time::Duration;

use scenario_harness::actor::{
    originating_role, ActorCall, Barrier, Branch, CseqShift, Disposition, Expect, Goal, GoalStep,
    LegPhase, NewCall, NewCallAnswer, Reattempt, StateInner,
};
use scenario_harness::WaiverScope;

use crate::{payload, FuzzConfig, Rng};

/// The early re-attempts' delays past the caller's end: at once, near T1,
/// and either side of Timer I (T4 = 5 s, RFC 3261 §17.2.1) that holds the
/// system's answered INVITE transaction, never on it.
const EARLY: [Duration; 4] = [
    Duration::from_millis(30),
    Duration::from_millis(350),
    Duration::from_millis(4600),
    Duration::from_millis(5400),
];

/// A late re-attempt's delay past every leg's end: twice the longest window
/// in which the system remembers an ended call's identity (a resurrected
/// call's 300 s tombstone), well past the 212 s it refuses a discharged one
/// and the 64·T1 its transactions and Call-ID budget linger.
const LATE: Duration = Duration::from_secs(600);

/// The finals a callee refuses with.
const REFUSALS: [u16; 3] = [480, 486, 603];

/// How the drawn call ends before its re-attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    /// The callee refuses the INVITE, the system relays it.
    Relayed(u16),
    /// The system refuses the INVITE itself: it requires an extension.
    Local,
    /// The caller CANCELs its ringing INVITE.
    Cancelled,
    /// The call as drawn, answered and released by a BYE, or CANCELled.
    Released,
}

/// With `config.reattempt_pct` percent, the caller of a two-party call
/// re-attempts its INVITE once it ended, as drawn. Only on a run whose
/// network neither loses, delays nor echoes, never on a call whose party
/// withholds its ACK or PRACK, copies a message or strays once its dialog
/// ended. The draw is named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let faulted = config.lossy || config.echoes;
    let late_traffic = call.actors.iter().any(|a| a.answers.late_copy.is_some())
        || call.actors.iter().any(|a| a.answers.after_end.is_some());
    if faulted || late_traffic || crate::holds::withheld(call) || call.actors.len() != 2 {
        return;
    }
    if !rng.chance(config.reattempt_pct) {
        return;
    }
    let after = match rng.below(4) {
        0 => After::Relayed(*rng.pick(&REFUSALS)),
        1 => After::Local,
        2 => After::Cancelled,
        _ => After::Released,
    };
    let cseq = match rng.below(4) {
        0 => CseqShift::Same,
        1 => CseqShift::Up(1),
        2 => CseqShift::Up(100 + rng.below(10_000) as u32),
        _ => CseqShift::Down(1 + rng.below(500) as u32),
    };
    let late = rng.chance(25);
    let answer = match rng.chance(70) {
        true => NewCallAnswer::Accept,
        false => NewCallAnswer::Refuse(*rng.pick(&REFUSALS)),
    };
    let re = Reattempt {
        cseq,
        new_tag: rng.chance(50),
        sent_by_port: rng.chance(30).then(|| 40_000 + rng.below(20_000) as u16),
        drops_require: after == After::Local,
        after: if late { LATE } else { *rng.pick(&EARLY) },
        late,
        answer,
    };
    if !reshape(call, after) {
        return;
    }
    let caller = originating_role(&call.actors);
    let unreached = after == After::Local;
    for actor in &mut call.actors {
        match actor.role == caller {
            true => actor.answers.reattempt = Some(re),
            false => actor.answers.new_call = Some(NewCall { answer, unreached }),
        }
    }
    notes.push(format!("reattempt:{}", label(after, &re)));
    waive(call, caller);
}

/// End `call` as `after` says: its caller keeps its INVITE alone, and its
/// callee refuses it, never sees it, or rings until the caller's CANCEL.
/// `false` where the call has no INVITE to keep.
fn reshape(call: &mut ActorCall, after: After) -> bool {
    if after == After::Released {
        return true;
    }
    let caller = originating_role(&call.actors);
    let Some(alice) = call.actors.iter().position(|a| a.role == caller) else { return false };
    let Some(invite) = call.actors[alice]
        .goals
        .iter()
        .position(|g| matches!(g.step, GoalStep::Invite { plan: Some(_), .. }))
    else {
        return false;
    };
    let mut kept = call.actors[alice].goals.remove(invite);
    if let (After::Local, GoalStep::Invite { plan: Some(plan), .. }) = (after, &mut kept.step) {
        plan.headers.push(("Require".to_string(), payload::UNKNOWN_EXTENSION.to_string()));
    }
    call.actors[alice].goals = vec![kept];
    let callee = call.actors.iter().position(|a| a.role != caller).unwrap_or(alice);
    let callee_role = call.actors[callee].role;
    call.actors[callee].goals.clear();
    let ended =
        |role: &'static str| move |s: &StateInner| s.leg(role).phase() == LegPhase::Terminated;
    let (disposition, expect, watched) = match after {
        After::Relayed(code) => {
            (Disposition::Reject(code), Expect::one(Branch::rejected(code)), callee_role)
        }
        After::Local => (Disposition::Answer, Expect::one(Branch::rejected(420)), caller),
        _ => (Disposition::RingThenSilent, Expect::one(Branch::ABANDONED), callee_role),
    };
    call.actors[callee].disposition = disposition;
    call.expect = expect;
    call.plan = vec![scenario_harness::actor::phase("fz_reattempt_first_end", ended(watched))];
    if after == After::Cancelled {
        let provisional = move |s: &StateInner| s.leg(caller).heard_provisional();
        let cancel = Goal::new(
            Barrier::pred("fz_provisional", provisional),
            GoalStep::Cancel { stated: vec![] },
        )
        .after(Duration::from_millis(200));
        call.actors[alice].goals.push(cancel);
    }
    true
}

/// The rules a re-attempt breaks by being one, waived on the caller's agent
/// and on INVITE alone (conditionally: the audit reads a re-attempt as a
/// request of the first INVITE's dialog only where one formed, or under that
/// INVITE's From tag): its CSeq continues no run of that tag's requests where
/// it is not the next, and once the first call was answered, it carries no
/// To-tag on the Call-ID of a confirmed dialog (RFC 3261 §12.2.1.1).
const REATTEMPT_RULES: [&str; 2] = ["cseq-in-dialog-order", "in-dialog-to-tag"];

/// Waive on the caller's agent the rules its re-attempt breaks on purpose.
fn waive(call: &mut ActorCall, caller: &str) {
    let Some(party) =
        call.actors.iter().find(|a| a.role == caller).map(|a| a.agent.name().to_string())
    else {
        return;
    };
    for rule in REATTEMPT_RULES {
        let why =
            format!("{party} re-attempts its INVITE on its Call-ID on purpose (RFC 3261 §8.1.3.5)");
        let waiver =
            WaiverScope::rule(rule, why).on_party(&party).on_method("INVITE").conditional();
        call.waivers.push(waiver);
    }
}

/// The draw's label: how the call ended, then the re-attempt's CSeq, tag,
/// sent-by, delay and the callee's answer to a new call.
fn label(after: After, re: &Reattempt) -> String {
    let after = match after {
        After::Relayed(code) => format!("relayed{code}"),
        After::Local => "local420".to_string(),
        After::Cancelled => "cancel487".to_string(),
        After::Released => "released".to_string(),
    };
    let cseq = match re.cseq {
        CseqShift::Same => "cseq=".to_string(),
        CseqShift::Up(n) => format!("cseq+{n}"),
        CseqShift::Down(n) => format!("cseq-{n}"),
    };
    let tag = if re.new_tag { "tag:new" } else { "tag:same" };
    let port = re.sent_by_port.map(|p| format!("/port{p}")).unwrap_or_default();
    let answer = match re.answer {
        NewCallAnswer::Accept => "200".to_string(),
        NewCallAnswer::Refuse(code) => code.to_string(),
    };
    let when = if re.late { "late".to_string() } else { format!("{}ms", re.after.as_millis()) };
    format!("{after}/{cseq}/{tag}{port}/{when}/new-call:{answer}")
}
