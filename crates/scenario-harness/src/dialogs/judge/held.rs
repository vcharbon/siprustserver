//! The heap bytes a [`DialogJudge`] holds, an estimate ([`crate::held`]):
//! its party's name, its dialog table, the reliable provisionals its UA sent
//! and the verdicts it recorded; its opt-ins apart, which a harness shares
//! with every UA it binds and a load call's binder gives each UA alone.

use std::sync::Mutex;

use super::{DialogJudge, Inner, RecordedVerdict};
use crate::dialogs::{DialogVerdict, VerdictKind};
use crate::held::{in_arc, HeldBytes};
use crate::WaiverScope;

impl HeldBytes for DialogJudge {
    fn held_bytes(&self) -> usize {
        let DialogJudge { party, opt_ins: _, origin: _, inner } = self;
        let Inner { judging: _, table, reliable, recorded } = &*inner.lock().unwrap();
        party.held_bytes() + table.held_bytes() + reliable.held_bytes() + recorded.held_bytes()
    }
}

impl DialogJudge {
    /// The heap bytes of its opt-ins' allocation with what it owns, an
    /// estimate: its own only when no other judge shares them.
    pub fn opt_ins_held_bytes(&self) -> usize {
        in_arc::<Mutex<Vec<WaiverScope>>>(self.opt_ins.lock().unwrap().held_bytes())
    }
}

impl HeldBytes for WaiverScope {
    fn held_bytes(&self) -> usize {
        let WaiverScope {
            rule,
            party,
            position: _,
            conditional: _,
            method,
            since: _,
            once_per_dialog: _,
            terminating: _,
            kind,
            ssrc: _,
            opened_by,
            cut_until_ms: _,
            seen_from_ms: _,
            justification,
        } = self;
        rule.held_bytes()
            + party.held_bytes()
            + method.held_bytes()
            + kind.held_bytes()
            + opened_by.held_bytes()
            + justification.held_bytes()
    }
}

impl HeldBytes for RecordedVerdict {
    fn held_bytes(&self) -> usize {
        let RecordedVerdict { verdict, at: _, sender: _, placed: _ } = self;
        verdict.held_bytes()
    }
}

impl HeldBytes for DialogVerdict {
    fn held_bytes(&self) -> usize {
        let DialogVerdict {
            method,
            call_id,
            from_tag,
            to_tag,
            cseq: _,
            terminating: _,
            kind,
            explained: _,
        } = self;
        method.held_bytes()
            + call_id.held_bytes()
            + from_tag.held_bytes()
            + to_tag.held_bytes()
            + kind.held_bytes()
    }
}

impl HeldBytes for VerdictKind {
    fn held_bytes(&self) -> usize {
        match self {
            VerdictKind::UnknownDialog { header: _, unknown, held } => {
                unknown.held_bytes() + held.held_bytes()
            }
            VerdictKind::Crossed { by: _, broke } => broke.held_bytes(),
            VerdictKind::LossExplained { broke } => broke.held_bytes(),
            VerdictKind::Ended { .. }
            | VerdictKind::CseqBackwards { .. }
            | VerdictKind::CseqSkip { .. }
            | VerdictKind::OnEarlyDialog { .. }
            | VerdictKind::EndedAnswered { .. } => 0,
        }
    }
}
