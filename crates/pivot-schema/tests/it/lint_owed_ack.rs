//! Lint of an owed ACK on the base document of [`super::lint`]: the ACK the
//! SUT owes a 2xx its relayed INVITE took, where the answerer's BYE ended the
//! dialog before any ACK of it and the capture holds none (§6.3). The step
//! names no captured message, and the flag names the pass that derived it.

use serde_json::{json, Value};

use super::lint::{answered, assert_clean, assert_fires, captured_base, flow};

/// The answered base document as a capture, then the answerer's BYE (`s5`)
/// and the owed ACK expectation after it (`s6`), which carries no `observed`.
fn owed(d: &mut Value) {
    answered(d);
    captured_base(d);
    flow(d).push(json!({
        "id": "s5", "leg": "B", "op": "send", "in_dialog": true,
        "msg": { "method": "BYE" },
        "observed": { "leg": 0, "msg": 4, "at_us": 40 },
        "delay": { "ms": 0, "from": "step:s4", "compressible": true, "timer_linked": false }
    }));
    flow(d).push(json!({
        "id": "s6", "leg": "B", "op": "expect", "check": "record", "auto": true,
        "in_dialog": true,
        "msg": { "method": "ACK", "cseq": 1 },
        "delay": { "ms": 0, "from": "step:s5", "compressible": true, "timer_linked": false }
    }));
}

/// The flag the owed-ACK pass writes beside what it derived.
fn declares(d: &mut Value) {
    d["case"]["annotations"] = json!({ "flags": [{
        "kind": "owed-ack-expected",
        "detail": "s6 (leg B, acknowledges s3, after s5)"
    }]});
}

/// Both halves gate: the flag, and an in-dialog automatic ACK expectation and
/// no other step. The flag on another step's missing coordinate, or the right
/// shape without the flag, still fires.
#[test]
fn a_captured_document_may_expect_an_owed_ack_the_capture_holds_none_of() {
    assert_clean("capture/observed-missing", |d| {
        owed(d);
        declares(d);
    });
    assert_fires("capture/observed-missing", |d| {
        owed(d);
        declares(d);
        flow(d)[5]["msg"] = json!({ "status": 200, "reason": "OK", "cseq-method": "BYE" });
        flow(d)[5]["auto"] = json!(false);
    });
    assert_fires("capture/observed-missing", owed);
}

/// The exemption covers the steps the flag names and no other: an automatic
/// ACK expectation of the same shape it does not name still fires.
#[test]
fn an_owed_ack_the_flag_does_not_name_is_refused() {
    assert_fires("capture/observed-missing", |d| {
        owed(d);
        d["case"]["annotations"] = json!({ "flags": [{
            "kind": "owed-ack-expected",
            "detail": "s9 (leg B, acknowledges s3, after s5)"
        }]});
    });
}
