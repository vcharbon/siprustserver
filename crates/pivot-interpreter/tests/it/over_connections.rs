//! A leg whose endpoint is bound over connections states their transport in its Via and
//! in its Contact (RFC 3261 §18.1.1, §19.1.4): what the system answers and dials it by.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use pivot_interpreter::{
    Booking, ClockMode, IdentityBindings, Lane, RunConfig, Sut, UriComposer, VerdictStatus,
};
use pivot_schema::PivotV3;
use scenario_harness::Harness;
use sip_net_testkit::SimulatedSignalingNetwork;

struct Composer;

impl UriComposer for Composer {
    fn compose(&self, pos: &str, _form: Option<&str>, _is_ruri: bool) -> Option<String> {
        (pos == "caller").then(|| "sip:15551234@pivot.invalid".to_string())
    }

    fn frozen(&self, value: &str, _kind: Option<&str>, _is_ruri: bool) -> String {
        value.to_string()
    }
}

struct Idle;

impl Sut for Idle {
    fn active_calls(&self) -> usize {
        0
    }

    fn observe(&self, name: &str) -> Result<Option<String>, String> {
        Err(format!("{name:?} is not an observable this lane publishes"))
    }
}

/// A caller refused with a 486.
fn document(system: &str) -> PivotV3 {
    let delay = |from: &str| serde_json::json!({ "compressible": true, "from": from, "ms": 0, "timer_linked": false });
    let doc = serde_json::json!({
        "pivot_version": 3,
        "actors": [{ "endpoint": "ep-caller", "id": "uac1", "identity": "caller", "kind": "uac" }],
        "calls": [{ "attempts": [], "caller_leg": "A", "id": "c1" }],
        "case": { "family": "transparent", "id": "over-connections", "lanes": { "upstream-demo": "ok" },
                  "origin": "authored", "title": "over connections", "variant": "repro" },
        "endpoints": [{ "binding": "dedicated", "id": "ep-caller",
                        "observed": "127.0.0.1:5060", "side": "peer" }],
        "identities": [{ "forms": ["private"], "kind": "external-caller", "name": "caller" }],
        "legs": [{ "actor": "uac1", "dir": "out", "id": "A" }],
        "timing": { "expect_budget_ms": 10000, "settle_budget_ms": 10000 },
        "flow": [
            { "id": "s1", "leg": "A", "op": "send", "delay": delay("trigger"),
              "msg": { "method": "INVITE",
                       "body": { "ref": "resources/uac1_offer.sdp", "rewrite": ["c=addr", "m=port"] },
                       "ruri": { "frozen": format!("sip:15556789@{system}") },
                       "from": { "form": "private", "pos": "caller" },
                       "to": { "frozen": "sip:15556789@pivot.invalid" } } },
            { "id": "s2", "leg": "A", "op": "expect", "check": "record", "delay": delay("step:s1"),
              "msg": { "cseq-method": "INVITE", "reason": "Busy Here", "status": 486 } }
        ]
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

#[tokio::test(start_paused = true)]
async fn a_leg_states_the_transport_of_its_endpoint_in_its_via_and_contact() {
    let network = SimulatedSignalingNetwork::new(1);
    let h = Harness::over_connections("pivot-over-connections", network);
    let alice = h.agent("alice", "127.0.0.1:5167").await;
    let sys = h.agent("sys", "127.0.0.1:5194").await;
    let config = RunConfig::new("upstream-demo", ClockMode::Virtual, sys.addr().to_string())
        .with_identities(IdentityBindings::new().bind("caller", "private", "15551234"));
    let lane = Lane {
        agents: BTreeMap::from([("uac1".to_string(), alice.clone())]),
        route_target: sys.addr(),
        leg_route_targets: Default::default(),
        media: Booking::new("127.0.0.1", 40100),
        base_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
        composer: &Composer,
        events: None,
        injector: None,
        tap: None,
        window: pivot_interpreter::Window::NONE,
        hangup: Default::default(),
        reader: Arc::new(sip_message::CustomParser::built()),
    };
    let dir = std::env::temp_dir().join("pivot-runs").join("over-connections");
    let system = async {
        let mut uas = sys.receive("INVITE").await;
        let stated = |name: &str| {
            let header = uas.request().headers().iter().find(|header| header.name == name);
            header.map(|header| header.value.to_string()).unwrap_or_default()
        };
        let (via, contact) = (stated("Via"), stated("Contact"));
        uas.respond(486, "Busy Here").await;
        uas.expect_ack().await;
        (via, contact)
    };
    let document = document(&sys.addr().to_string());
    let (outcome, (via, contact)) =
        tokio::join!(pivot_interpreter::replay(document, config, lane, &Idle, &dir), system);
    let outcome = outcome.expect("the run replays and leaves its bundle");

    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    assert!(via.starts_with(&format!("SIP/2.0/TCP {}", alice.addr())), "{via}");
    assert!(contact.contains(&format!("@{};transport=tcp>", alice.addr())), "{contact}");
    let _ = h.finish().await;
}
