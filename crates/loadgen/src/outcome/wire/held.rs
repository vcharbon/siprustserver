//! The heap bytes a call's [`WireFacts`] hold, an estimate
//! ([`scenario_harness::held`]): the caller's facts and each callee leg's,
//! with the requests, failures and pending requests each keeps.

use scenario_harness::held::HeldBytes;

use super::{LegFacts, LegRequest, WireFacts, WireFailure};

impl HeldBytes for WireFacts {
    fn held_bytes(&self) -> usize {
        let WireFacts {
            call_id,
            setup_tags,
            invite_cseq: _,
            started_at_ms: _,
            trying_at_ms: _,
            first_provisional_at_ms: _,
            setup_ended_at_ms: _,
            answered_at_ms: _,
            final_code: _,
            final_cause,
            final_retry_after_s: _,
            final_server,
            final_user_agent,
            sent_finals,
            early_media: _,
            cancelled: _,
            bye: _,
            bye_received: _,
            bye_received_at_ms: _,
            saw_481: _,
            received,
            failures,
            legs,
            pending,
            finals,
            sealed: _,
            failures_at_seal: _,
            teardown_released: _,
            leg_headers: _,
            excused: _,
            lost_copies: _,
            held_copies: _,
            refusal_unacked: _,
            crossed_at_ms,
        } = self;
        call_id.held_bytes()
            + names_held(setup_tags)
            + final_cause.held_bytes()
            + final_server.held_bytes()
            + final_user_agent.held_bytes()
            + finals_held(sent_finals)
            + received.held_bytes()
            + failures.held_bytes()
            + legs.held_bytes()
            + pending.held_bytes()
            + finals.held_bytes()
            + crossed_at_ms.as_ref().map_or(0, Vec::capacity) * std::mem::size_of::<i64>()
    }
}

impl HeldBytes for LegFacts {
    fn held_bytes(&self) -> usize {
        let LegFacts {
            role,
            setup_tags,
            setup_call_ids,
            call_id,
            headers,
            invite_cseq: _,
            final_code: _,
            final_at_ms: _,
            early_media: _,
            cancelled: _,
            received,
            failures,
            sent_finals,
            pending,
            finals,
        } = self;
        role.held_bytes()
            + finals_held(sent_finals)
            + call_id.held_bytes()
            + names_held(setup_tags)
            + names_held(setup_call_ids)
            + headers.iter().map(|(n, v)| n.held_bytes() + v.held_bytes()).sum::<usize>()
            + headers.capacity() * std::mem::size_of::<(String, String)>()
            + received.held_bytes()
            + failures.held_bytes()
            + pending.held_bytes()
            + finals.held_bytes()
    }
}

/// The heap bytes of a side's setup tags or Call-IDs.
fn names_held(names: &Vec<String>) -> usize {
    names.iter().map(String::held_bytes).sum::<usize>()
        + names.capacity() * std::mem::size_of::<String>()
}

/// The heap bytes of a side's sent finals.
fn finals_held(sent: &Vec<(String, u16)>) -> usize {
    sent.iter().map(|(m, _)| m.held_bytes()).sum::<usize>()
        + sent.capacity() * std::mem::size_of::<(String, u16)>()
}

impl HeldBytes for LegRequest {
    fn held_bytes(&self) -> usize {
        let LegRequest { at_ms: _, method, cseq: _, subscription_state, body } = self;
        method.held_bytes() + subscription_state.held_bytes() + body.held_bytes()
    }
}

impl HeldBytes for WireFailure {
    fn held_bytes(&self) -> usize {
        let WireFailure { at_ms: _, method, code: _, placed: _, body: _ } = self;
        method.held_bytes()
    }
}
