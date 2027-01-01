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

/// A party of a system nobody stands: the run's first cell waits its 30 s and is failed as
/// the environment's, the next at once, and the one that finds the party connected runs. A
/// later run waits again, a cell told to hang up no longer.
#[tokio::test(start_paused = true)]
async fn a_run_waits_once_for_its_parties_and_its_cells_share_the_fault() {
    use sip_net::{BindStreamOpts, BindUdpOpts};
    use tokio::time::{sleep, Duration, Instant};

    let sim = Arc::new(sip_net_testkit::SimulatedSignalingNetwork::new(1));
    let party = serde_json::json!({
        "address": "192.0.2.20:5070", "transport": "tcp", "outsides": ["192.0.2.1:5060"]
    });
    let party: PartySpec = serde_json::from_value(party).expect("a party");
    let parties = Parties::over(sim.clone(), &[party], &Clock::test_at(0)).expect("taken");
    let at = "192.0.2.20:5070".parse().expect("an address");
    let _bound = parties.fabric().bind_udp(BindUdpOpts::new(at, 64)).await.expect("binds");
    let (began, going_on) = (Instant::now(), HangUp::default());

    for _ in 0..2 {
        let Err(Failure::Environment(why)) = parties.ready(&going_on).await else {
            panic!("nobody is there")
        };
        let who = "the parties: 0 of 1 connections opened; 192.0.2.20:5070 to 192.0.2.1:5060: ";
        assert!(why.starts_with(who), "{why}");
        assert_eq!(began.elapsed().as_secs(), 30);
    }
    let opts = BindUdpOpts::new("192.0.2.1:5060".parse().expect("an address"), 64);
    let securing = Arc::new(sip_net_testkit::PeersByAddress);
    let system = sim.bind_stream(BindStreamOpts::new(opts).secured_by(securing)).await;
    sleep(Duration::from_secs(3)).await;
    parties.ready(&going_on).await.expect("connected since");

    drop(system);
    sleep(Duration::from_secs(3)).await;
    parties.ready(&going_on).await.expect("lost in the run: waited for by nobody");
    parties.run_ended().await;
    let told = HangUp::default();
    told.raise();
    let asked = Instant::now();
    assert!(matches!(parties.ready(&told).await, Err(Failure::Stopped(_))));
    assert_eq!(asked.elapsed(), Duration::ZERO);
}
