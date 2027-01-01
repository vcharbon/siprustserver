//! The scene of a call one of whose sides is secured: a relay that keys its
//! sides with test keys ([`FakeSecuringPort`]), a route that states which
//! side is secured, and the descriptions of a party that speaks SRTP.

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::anchor::{AnchorPort, MediaSecurity, SideSecurity, SrtpSuite};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaSut, B2buaSutBuilder, FakeSecuringPort, ToldSecurity};
use call::features::FeatureActivations;
use scenario_harness::run::RunReport;
use scenario_harness::{Harness, WaiverScope};
use srtp::{sdes, MasterKey, Suite};

use crate::scene::Anchored;

pub const GCM_256: &str = "AEAD_AES_256_GCM";
pub const GCM_128: &str = "AEAD_AES_128_GCM";
pub const SHA1_80: &str = "AES_CM_128_HMAC_SHA1_80";

/// A side secured under every suite, the strongest first.
pub fn every_suite() -> SideSecurity {
    SideSecurity::Secured { suites: SrtpSuite::ALL.to_vec() }
}

/// The caller side secured, the callee side plain.
pub fn secured_caller() -> MediaSecurity {
    MediaSecurity { caller: every_suite(), callee: SideSecurity::Plain }
}

/// The callee side secured, the caller side plain.
pub fn secured_callee() -> MediaSecurity {
    MediaSecurity { caller: SideSecurity::Plain, callee: every_suite() }
}

/// An anchored scene routing every call to bob, and the port that keys it.
pub struct Secured {
    pub anchored: Anchored,
    pub port: Arc<FakeSecuringPort>,
}

impl Secured {
    /// The scene `name`, its calls' sides secured as `security` states.
    pub async fn new(name: &str, security: MediaSecurity) -> Self {
        Self::routed(name, move |features| features.media_security = Some(security.clone())).await
    }

    /// The scene `name`, the features of its calls' route as `state` leaves
    /// them.
    pub async fn routed(
        name: &str,
        state: impl Fn(&mut FeatureActivations) + Send + Sync + 'static,
    ) -> Self {
        let build = |bob_port| {
            let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                state(&mut route.features);
                NewCallResponse::Route(route)
            });
            B2buaSut::builder(Arc::new(decision.build())).keep_terminated_calls()
        };
        Self::deciding(name, build).await
    }

    /// The scene `name`, its B2BUA the one `build` makes from bob's port.
    pub async fn deciding(name: &str, build: impl FnOnce(u16) -> B2buaSutBuilder) -> Self {
        Self::deciding_on(Harness::new(name), build).await
    }

    /// [`deciding`](Self::deciding) on the harness `h`: a fabric of the test's
    /// own.
    pub async fn deciding_on(h: Harness, build: impl FnOnce(u16) -> B2buaSutBuilder) -> Self {
        let mut kept = None;
        let keyed = |anchor| {
            let port = FakeSecuringPort::over(Arc::new(anchor));
            kept = Some(port.clone());
            port as Arc<dyn AnchorPort>
        };
        let anchored = Anchored::through_on(h, 8, keyed, build).await;
        Self { anchored, port: kept.expect("the scene made its port") }
    }

    /// Asserts that the relay refused no command, then finishes the scene.
    pub async fn finish(self) -> RunReport {
        assert_eq!(self.port.refused(), Vec::<String>::new(), "the relay takes every command");
        self.anchored.finish().await
    }

    /// [`finish`](Self::finish), `party` having answered an offer of SRTP in
    /// the clear.
    pub async fn finish_answered_in_the_clear_by(self, party: SocketAddr) -> RunReport {
        let why = "a party that breaks the negotiation of its keys";
        self.finish_with("answer-stream-matches-offer", why, party).await
    }

    /// [`finish`](Self::finish), a message of `party`'s having arrived again
    /// past a later description of its own.
    pub async fn finish_repeated_by(self, party: SocketAddr) -> RunReport {
        let why = "a copy of an earlier description arrives past a later one";
        self.finish_with("sdp-origin-continuity", why, party).await
    }

    async fn finish_with(self, rule: &'static str, why: &str, party: SocketAddr) -> RunReport {
        assert_eq!(self.port.refused(), Vec::<String>::new(), "the relay takes every command");
        let scene = &self.anchored.scene;
        let name = if party == scene.bob.addr() { "bob" } else { "alice" };
        scene.h.waive(WaiverScope::rule(rule, why).on_party(name));
        self.anchored.finish_with_peer_finding(&[(rule, party)]).await
    }
}

/// A test key of `suite`, its octets counting up from `first`, as a
/// description writes it.
pub fn key(suite: &str, first: u8) -> String {
    let suite = Suite::from_name(suite).expect("a served suite");
    let octets: Vec<u8> = (first..).take(suite.key_len() + suite.salt_len()).collect();
    let (key, salt) = octets.split_at(suite.key_len());
    sdes::write(&MasterKey::new(suite, key, salt).unwrap()).as_str().to_string()
}

/// Alice's later description, her session's next version, received where she
/// was.
pub fn reoffer() -> String {
    crate::scene::OFFER.replace("2890844526 IN", "2890844527 IN")
}

/// The `crypto` attribute stating `params` for `suite` under `tag`.
pub fn line(tag: u32, suite: &str, params: &str) -> String {
    format!("a=crypto:{tag} {suite} {params}")
}

/// `sdp`, a description of one stream, as a party that secures it writes it:
/// under these `lines`.
pub fn securing(sdp: &str, lines: &[String]) -> String {
    let lines: String = lines.iter().map(|line| format!("{line}\r\n")).collect();
    sdp.replace("RTP/AVP", "RTP/SAVP") + &lines
}

/// The transport and the `crypto` lines of `body`'s only stream.
pub fn stated(body: &[u8]) -> (String, Vec<String>) {
    let text = String::from_utf8_lossy(body);
    let media = text.lines().find(|line| line.starts_with("m=")).expect("a stream");
    let transport = media.split(' ').nth(2).expect("a transport").to_string();
    let lines = text.lines().filter(|line| line.starts_with("a=crypto"));
    (transport, lines.map(str::to_string).collect())
}

/// What [`stated`] reads of a description under `lines`.
pub fn under(lines: &[String]) -> (String, Vec<String>) {
    ("RTP/SAVP".to_string(), lines.to_vec())
}

/// What [`stated`] reads of a description in the clear.
pub fn plain() -> (String, Vec<String>) {
    ("RTP/AVP".to_string(), Vec::new())
}

/// A side told of the party's key `party` and the relay's `ours`.
pub fn keyed(party: &str, ours: &str) -> ToldSecurity {
    ToldSecurity::Keyed { party: party.to_string(), ours: ours.to_string() }
}
