use super::*;

#[test]
fn a_composed_configuration_reads_the_generation_values_and_keeps_the_node_values() {
    let node = B2buaConfig {
        sip_local_ip: "192.0.2.7".to_string(),
        keepalive_interval_sec: 45,
        relay_headers: vec!["X-Node".to_string()],
        privacy_service: true,
        own_release_reason: None,
        ..B2buaConfig::default()
    };
    let values = GenerationValues {
        relay_headers: vec!["X-Generation".to_string()],
        privacy_service: false,
        own_release_reason: Some("SIP;cause=200".to_string()),
        relayed_cancel_reason: CancelReason::Q850CauseAlone,
        ..GenerationValues::default()
    };

    let composed = node.with_generation(&values);

    assert_eq!(composed.relay_headers, ["X-Generation"]);
    assert!(!composed.privacy_service);
    assert_eq!(composed.own_release_reason.as_deref(), Some("SIP;cause=200"));
    assert_eq!(composed.relayed_cancel_reason, CancelReason::Q850CauseAlone);
    assert_eq!(composed.sip_local_ip, "192.0.2.7");
    assert_eq!(composed.keepalive_interval_sec, 45);
    assert_eq!(node.relay_headers, ["X-Node"], "the node's own configuration is left as it is");
}
