//! The heap bytes a call's [`WireFacts`] hold, an estimate
//! ([`scenario_harness::held`]): the caller's facts and each callee leg's,
//! with the requests, failures and pending requests each keeps.

use scenario_harness::held::HeldBytes;

use super::{LegFacts, LegRequest, WireFacts, WireFailure};

impl HeldBytes for WireFacts {
    fn held_bytes(&self) -> usize {
        let WireFacts {
            call_id,
            invite_cseq: _,
            started_at_ms: _,
            trying_at_ms: _,
            first_provisional_at_ms: _,
            setup_ended_at_ms: _,
            answered_at_ms: _,
            final_code: _,
            final_cause,
            final_retry_after_s: _,
            early_media: _,
            cancelled: _,
            bye: _,
            bye_received: _,
            saw_481: _,
            received,
            failures,
            legs,
            pending,
            finals,
            sealed: _,
            failures_at_seal: _,
            teardown_released: _,
        } = self;
        call_id.held_bytes()
            + final_cause.held_bytes()
            + received.held_bytes()
            + failures.held_bytes()
            + legs.held_bytes()
            + pending.held_bytes()
            + finals.held_bytes()
    }
}

impl HeldBytes for LegFacts {
    fn held_bytes(&self) -> usize {
        let LegFacts {
            role,
            invite_cseq: _,
            final_code: _,
            early_media: _,
            cancelled: _,
            received,
            failures,
            pending,
            finals,
        } = self;
        role.held_bytes()
            + received.held_bytes()
            + failures.held_bytes()
            + pending.held_bytes()
            + finals.held_bytes()
    }
}

impl HeldBytes for LegRequest {
    fn held_bytes(&self) -> usize {
        let LegRequest { at_ms: _, method, cseq: _, subscription_state, body } = self;
        method.held_bytes() + subscription_state.held_bytes() + body.held_bytes()
    }
}

impl HeldBytes for WireFailure {
    fn held_bytes(&self) -> usize {
        let WireFailure { at_ms: _, method, code: _, placed: _ } = self;
        method.held_bytes()
    }
}
