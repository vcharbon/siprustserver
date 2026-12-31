use super::*;

fn refusal(party: serde_json::Value) -> String {
    let party: PartySpec = serde_json::from_value(party).expect("a party");
    let fabric = Arc::new(sip_net::RealSignalingNetwork::new());
    match Parties::over(fabric, &[party], &Clock::system()) {
        Err(Failure::Refused(why)) => why,
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("taken"),
    }
}

#[test]
fn a_party_that_cannot_connect_as_stated_is_refused_naming_it() {
    let at = "127.0.0.1:5070";
    let system = "127.0.0.1:5060";
    for (party, why) in [
        (
            serde_json::json!({ "address": "127.0.0.1:0", "transport": "tcp", "outsides": [system] }),
            "a port of its own",
        ),
        (serde_json::json!({ "address": at, "transport": "tcp", "outsides": [] }), "outsides"),
        (
            serde_json::json!({ "address": at, "transport": "tcp", "outsides": [system], "name": "a" }),
            "of a party on TLS",
        ),
        (
            serde_json::json!({ "address": at, "transport": "tls", "outsides": [system] }),
            "its certificates and its name",
        ),
        (
            serde_json::json!({
                "address": at, "transport": "tls", "outsides": [system],
                "certificates": "/nowhere", "name": "a"
            }),
            "no name@ip:port",
        ),
    ] {
        let refused = refusal(party);
        assert!(refused.starts_with("party at 127.0.0.1:") && refused.contains(why), "{refused}");
    }
}
