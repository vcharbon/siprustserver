//! The heap bytes a [`DialogJudge`] holds, an estimate ([`crate::held`]):
//! its party's name, its dialog table, the reliable provisionals its UA sent
//! and the verdicts it recorded. The run's opt-ins are shared with the
//! harness and not counted.

use super::{DialogJudge, Inner, RecordedVerdict};
use crate::dialogs::{DialogVerdict, VerdictKind};
use crate::held::HeldBytes;

impl HeldBytes for DialogJudge {
    fn held_bytes(&self) -> usize {
        let Inner { judging: _, table, reliable, recorded } = &*self.inner.lock().unwrap();
        self.party.held_bytes() + table.held_bytes() + reliable.held_bytes() + recorded.held_bytes()
    }
}

impl HeldBytes for RecordedVerdict {
    fn held_bytes(&self) -> usize {
        self.verdict.held_bytes()
    }
}

impl HeldBytes for DialogVerdict {
    fn held_bytes(&self) -> usize {
        let DialogVerdict { method, call_id, from_tag, to_tag, cseq: _, terminating: _, kind } =
            self;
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
