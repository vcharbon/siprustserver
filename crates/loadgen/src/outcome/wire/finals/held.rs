//! The heap bytes a side's [`Finals`] hold, an estimate
//! ([`scenario_harness::held`]): its sent order, the BYEs it learnt of, the
//! requests it was sent, and the refusals a later fact may still excuse.

use scenario_harness::held::HeldBytes;

use super::{Bye, Finals, OtherBye, SentOrder, Took};

impl HeldBytes for Finals {
    fn held_bytes(&self) -> usize {
        let Finals { sent, byes, lost_byes, other_byes, took, retriable, terminated, gone } = self;
        sent.held_bytes()
            + byes.held_bytes()
            + lost_byes.held_bytes()
            + other_byes.held_bytes()
            + took.held_bytes()
            + retriable.held_bytes()
            + terminated.held_bytes()
            + gone.held_bytes()
    }
}

impl HeldBytes for SentOrder {
    fn held_bytes(&self) -> usize {
        let SentOrder { highest: _, lost } = self;
        lost.held_bytes()
    }
}

impl HeldBytes for Bye {
    fn held_bytes(&self) -> usize {
        let Bye { sent: _, cseq: _, at_ms: _ } = self;
        0
    }
}

impl HeldBytes for OtherBye {
    fn held_bytes(&self) -> usize {
        let OtherBye { at_ms: _, took } = self;
        took.held_bytes()
    }
}

impl HeldBytes for Took {
    fn held_bytes(&self) -> usize {
        let Took { method, cseq: _, at_ms: _ } = self;
        method.held_bytes()
    }
}
