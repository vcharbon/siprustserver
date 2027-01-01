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

const PARTY: &str = "192.0.2.20:5070";
const SYSTEM: &str = "192.0.2.1:5060";

fn at(address: &str) -> SocketAddr {
    address.parse().expect("an address")
}

/// A party bound on a simulated network, and the system it connects to nowhere yet.
async fn party(
) -> (Arc<sip_net_testkit::SimulatedSignalingNetwork>, Parties, Box<dyn sip_net::UdpEndpoint>) {
    let sim = Arc::new(sip_net_testkit::SimulatedSignalingNetwork::new(1));
    let party = serde_json::json!({ "address": PARTY, "transport": "tcp", "outsides": [SYSTEM] });
    let party: PartySpec = serde_json::from_value(party).expect("a party");
    let parties = Parties::over(sim.clone(), &[party], &Clock::test_at(0)).expect("taken");
    let bound = parties.fabric().bind_udp(sip_net::BindUdpOpts::new(at(PARTY), 64)).await;
    (sim, parties, bound.expect("binds"))
}

async fn system(sim: &sip_net_testkit::SimulatedSignalingNetwork) -> Box<dyn sip_net::UdpEndpoint> {
    let opts = sip_net::BindStreamOpts::new(sip_net::BindUdpOpts::new(at(SYSTEM), 64));
    let securing = Arc::new(sip_net_testkit::PeersByAddress);
    sim.bind_stream(opts.secured_by(securing)).await.expect("binds")
}

/// After a run found nobody, the system takes the connection and ends it within the second:
/// a cell that asks in between does not end the wait of those after it.
#[tokio::test(start_paused = true)]
async fn a_connection_that_lasts_a_moment_connects_no_run() {
    use tokio::time::{sleep, Duration};
    let (sim, parties, _bound) = party().await;
    let going_on = HangUp::default();
    assert!(parties.ready(&going_on).await.is_err());
    let moment = system(&sim).await;
    while !parties.fabric().not_open().is_empty() {
        sleep(Duration::from_millis(1)).await;
    }
    let in_it = parties.ready(&going_on).await;
    drop(moment);
    sleep(Duration::from_secs(3)).await;
    assert!(in_it.is_err(), "the connection is not taken up yet");
    assert!(parties.ready(&going_on).await.is_err(), "nothing is open");

    let _back = system(&sim).await;
    sleep(Duration::from_secs(3)).await;
    parties.ready(&going_on).await.expect("taken up since");
}

/// What the bundle of a cell holds that ran from `since` on.
fn bundled(name: &str, parties: &Parties, since: i64) -> String {
    let bundle = std::env::temp_dir().join(format!("pivot-parties-{name}-{since}"));
    let _ = std::fs::remove_dir_all(&bundle);
    let bound = BTreeSet::from([at(PARTY)]);
    parties.write_met(&bundle, &bound, since, parties.left_out()).expect("written");
    std::fs::read_to_string(bundle.join(CONNECTIONS_FILE)).unwrap_or_default()
}

/// A cell that begins after the connection was lost and ends before it opens again is told
/// how it ended; one that begins once it is open again is told nothing.
#[tokio::test(start_paused = true)]
async fn a_cell_wholly_inside_an_outage_has_it_in_its_bundle() {
    use tokio::time::{sleep, Duration};
    let (sim, parties, _bound) = party().await;
    let system_up = system(&sim).await;
    parties.ready(&HangUp::default()).await.expect("connected");
    drop(system_up);
    sleep(Duration::from_secs(3)).await;
    parties.ready(&HangUp::default()).await.expect("its run began connected");

    let told = bundled("inside", &parties, 3_500);
    assert_eq!(told.lines().count(), 1, "{told:?}");
    assert!(told.contains("\"happened\":\"closed\""), "{told}");
    let _back = system(&sim).await;
    sleep(Duration::from_secs(3)).await;
    assert_eq!(bundled("after", &parties, 6_500), "");
}
