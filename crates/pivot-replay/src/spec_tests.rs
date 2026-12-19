use super::*;

/// The hosted block a lane of one address writes, as the base writes it.
const ONE_ADDRESS: &str = r#"{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob","sdp":"rewrite","media":"shape"}"#;

/// The same lane whose system takes the called side at an address of its own.
const TWO_SIDED: &str = r#"{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","called_side":"192.0.2.20:5060","egress_endpoint":"bob"}"#;

fn hosted(text: &str) -> HostedBlock {
    match serde_json::from_str::<LaneSpec>(text).expect("a lane block") {
        LaneSpec::Hosted(block) => block,
        LaneSpec::Simulated(_) => panic!("{text} names the simulated lane"),
    }
}

#[test]
fn a_one_address_block_names_no_called_side_and_writes_none_back() {
    let block = hosted(ONE_ADDRESS);
    assert_eq!(block.called_side, None);
    let written = serde_json::to_value(LaneSpec::Hosted(block)).expect("it serializes");
    assert!(written.get("called_side").is_none(), "{written}");
}

#[test]
fn a_two_sided_block_carries_its_called_side() {
    let block = hosted(TWO_SIDED);
    assert_eq!(block.called_side.as_deref(), Some("192.0.2.20:5060"));
    let written = serde_json::to_value(LaneSpec::Hosted(block)).expect("it serializes");
    assert_eq!(written["called_side"], "192.0.2.20:5060");
}
