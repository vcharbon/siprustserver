use pivot_interpreter::HangUp;
use serde_json::{json, Value};
use tokio::time::{sleep, Duration};

use super::*;
use crate::lanes::parties::tests::{at, party, system, PARTY, SYSTEM};

/// The lines the bundle of a cell named `name` holds that `watched` ends now, and what its
/// summary says.
fn told(name: &str, watched: &Watched<'_>, until: i64) -> (Vec<Value>, Vec<String>) {
    let bundle = std::env::temp_dir().join(format!("pivot-outages-{name}"));
    let _ = std::fs::remove_dir_all(&bundle);
    let said = watched.ended(&bundle, until);
    let lines = std::fs::read_to_string(bundle.join(CONNECTIONS_FILE)).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&bundle);
    (lines.lines().map(|line| serde_json::from_str(line).expect("JSON")).collect(), said)
}

fn bound() -> BTreeSet<SocketAddr> {
    BTreeSet::from([at(PARTY)])
}

/// A system away from 1 s for 3 s, as three cells meet it: one it went away from, one wholly
/// inside, and one that began once it was back.
#[tokio::test(start_paused = true)]
async fn a_cell_is_told_each_outage_it_had_an_instant_of_and_how_its_party_stood() {
    let (sim, parties, _bound) = party().await;
    let up = system(&sim).await;
    parties.ready(&HangUp::default()).await.expect("connected");
    let lost_at = parties.fabric().log().events().0[0].at_ms + 2_000;
    let (before, other) = (lost_at - 500, BTreeSet::from([at("192.0.2.77:5070")]));
    let met = Watched::from(before, &parties, bound());
    let of_others = Watched::from(before, &parties, other);
    sleep(Duration::from_millis(1_000)).await;
    drop(up);
    sleep(Duration::from_secs(1)).await;
    let down = parties.fabric().log().losses();
    let [down] = &down[..] else { panic!("{down:?}") };
    let from = down.at_ms;
    let inside = Watched::from(from + 500, &parties, bound());

    let (lines, said) = told("inside", &inside, from + 900);
    let outage = format!(
        "{PARTY} had no connection to {SYSTEM} from -500 ms on, closed by the other end: a \
         failure may come from it"
    );
    assert_eq!(said, std::slice::from_ref(&outage));
    assert_eq!(
        lines,
        [
            json!({ "party": PARTY, "listens": true, "notConnectedTo": [SYSTEM] }),
            json!({
                "outage": outage, "party": PARTY, "to": SYSTEM,
                "fromMs": from, "toMs": null, "ended": "closed"
            })
        ]
    );

    sleep(Duration::from_secs(2)).await;
    let _back = system(&sim).await;
    sleep(Duration::from_secs(3)).await;
    let (lines, said) = told("met", &met, from + 9_000);
    let [said] = &said[..] else { panic!("{said:?}") };
    let again = parties.fabric().log().losses()[0].again_after_ms.expect("open again");
    let (began, ended) = (from - before, from - before + again);
    assert!(said.contains(&format!("from {began} ms to {ended} ms")), "{said}");
    let happened: Vec<_> = lines.iter().filter_map(|line| line["happened"].as_str()).collect();
    assert_eq!(happened, ["closed", "opened"]);
    assert_eq!(lines.len(), 3, "the outage, and the events: {lines:?}");

    let after = Watched::from(from + again + 1, &parties, bound());
    assert_eq!(told("after", &after, from + 9_000), (vec![], vec![]));
    assert_eq!(told("of-others", &of_others, from + 9_000), (vec![], vec![]));
}

/// A party that does not listen is said to, connected or not.
#[tokio::test(start_paused = true)]
async fn a_cell_is_told_that_its_party_does_not_listen() {
    use crate::lanes::parties::PartySpec;
    let sim = std::sync::Arc::new(sip_net_testkit::SimulatedSignalingNetwork::new(1));
    let stated =
        json!({ "address": PARTY, "transport": "tcp", "listens": false, "outsides": [SYSTEM] });
    let stated: PartySpec = serde_json::from_value(stated).expect("a party");
    let clock = sip_clock::Clock::test_at(0);
    let parties = Parties::over(sim.clone(), &[stated], &clock).expect("taken");
    let opts = sip_net::BindUdpOpts::new(at(PARTY), 64);
    let _bound = sip_net::SignalingNetwork::bind_udp(parties.fabric(), opts).await.expect("binds");
    let _up = system(&sim).await;
    parties.ready(&HangUp::default()).await.expect("connected");

    let cell = Watched::from(60_000, &parties, bound());
    let stood = json!({ "party": PARTY, "listens": false, "notConnectedTo": [] });
    assert_eq!(told("deaf", &cell, 61_000), (vec![stood], vec![]));
}
