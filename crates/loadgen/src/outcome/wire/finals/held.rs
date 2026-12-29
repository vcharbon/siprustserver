//! The heap bytes a side's [`Finals`] hold, an estimate
//! ([`scenario_harness::held`]): the requests it sent while another awaited a
//! final, the BYEs it learnt of, the requests it was sent, and the refusals a
//! later fact may still excuse.

use scenario_harness::held::HeldBytes;

use super::{Awaiting, Bye, Finals, OtherBye, SentRequest, Taken, Took};

impl HeldBytes for Finals {
    fn held_bytes(&self) -> usize {
        let Finals { overtakers, byes, other_byes, took, retriable, terminated } = self;
        overtakers.held_bytes()
            + byes.held_bytes()
            + other_byes.held_bytes()
            + took.held_bytes()
            + retriable.held_bytes()
            + terminated.held_bytes()
    }
}

impl HeldBytes for SentRequest {
    fn held_bytes(&self) -> usize {
        let SentRequest { to_tag, cseq: _, method, branch, sent_at: _, placed: _ } = self;
        to_tag.held_bytes() + method.held_bytes() + branch.held_bytes()
    }
}

impl HeldBytes for Awaiting {
    fn held_bytes(&self) -> usize {
        let Awaiting { method, sent_at: _, placed: _, setup_refused: _, body: _, lost_2xx_ms } =
            self;
        method.held_bytes() + lost_2xx_ms.held_bytes()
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
        let Took { method, at_ms: _ } = self;
        method.held_bytes()
    }
}

impl HeldBytes for Taken {
    fn held_bytes(&self) -> usize {
        let Taken { latest, recent } = self;
        latest.held_bytes() + recent.held_bytes()
    }
}
