//! Calls through one node of two homes (ADR-0080), each home facing a
//! network of its own: north (192.0.2.0/24) and south (198.51.100.0/24).
//! Every scenario ends on the leak check ([`b2bua_harness::home_leaks`]).

mod across;
mod boundary;
mod budget;
mod cancelled_setup;
mod identity;
mod in_dialog;
mod no_call;
mod no_leg;
mod own_home;
mod owned_origin;
mod party_text;
mod prack;
mod refusal_awaiting_ack;
mod refusal_memo;
mod reinvite_cancel;
mod released;
mod repeats;
mod same_instant;
mod setup;
mod sides;
mod spelling;
mod straggler;
mod transfer;
mod wrong_home;

use std::net::SocketAddr;

use b2bua_harness::home_leaks::HomeLeaks;
use b2bua_harness::{settle_until, B2buaSut, B2buaSutBuilder, HomeRoutes};
use scenario_harness::{Agent, Harness};

pub(super) const NORTH: &str = "north";
pub(super) const SOUTH: &str = "south";
pub(super) const HOME_NORTH: &str = "192.0.2.10:5060";
pub(super) const HOME_SOUTH: &str = "198.51.100.10:5060";
const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "198.51.100.1:5060";
const CAROL: &str = "198.51.100.2:5060";
const DAVE: &str = "192.0.2.2:5060";

/// Why a run whose merged copy comes from another party has unnamed peers.
pub(super) const COPY_FROM_ANOTHER: &str = "a merged copy comes from another party";

/// Why a run where one party states another's identity has unnamed peers: named ones
/// do not meet under it, and each has a call of its own.
pub(super) const ANOTHERS_IDENTITY: &str = "a party calls under the identity of another";

/// alice's offer, her media on the north network.
pub(super) const OFFER_SDP: &str =
    "v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// bob's answer, his media on the south network.
pub(super) const ANSWER_SDP: &str =
    "v=0\r\no=bob 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// A node whose first home faces north and whose second faces south, alice
/// and dave on the north network, bob and carol on the south one.
pub(super) struct TwoHomes {
    pub h: Harness,
    pub alice: Agent,
    pub bob: Agent,
    pub carol: Agent,
    pub dave: Agent,
    pub sut: B2buaSut,
}

/// The parties' addresses a run's routes are stated over.
pub(super) struct Parties {
    pub alice: SocketAddr,
    pub bob: SocketAddr,
    pub carol: SocketAddr,
    pub dave: SocketAddr,
}

impl TwoHomes {
    /// The node of `name`'s run, its calls routed by `routes` of the parties'
    /// addresses.
    pub async fn start(name: &str, routes: impl FnOnce(&Parties) -> HomeRoutes) -> Self {
        Self::start_with(name, routes, |sut| sut).await
    }

    /// [`start`](Self::start), the node's builder given to `build` last.
    pub async fn start_with(
        name: &str,
        routes: impl FnOnce(&Parties) -> HomeRoutes,
        build: impl FnOnce(B2buaSutBuilder) -> B2buaSutBuilder,
    ) -> Self {
        Self::start_on(Harness::new(name), routes, build).await
    }

    /// [`start_with`](Self::start_with) on the harness `h`.
    pub async fn start_on(
        h: Harness,
        routes: impl FnOnce(&Parties) -> HomeRoutes,
        build: impl FnOnce(B2buaSutBuilder) -> B2buaSutBuilder,
    ) -> Self {
        let alice = h.agent("alice", ALICE).await;
        let bob = h.agent("bob", BOB).await;
        let carol = h.agent("carol", CAROL).await;
        let dave = h.agent("dave", DAVE).await;
        let (alice_at, bob_at) = (alice.addr(), bob.addr());
        let parties =
            Parties { alice: alice_at, bob: bob_at, carol: carol.addr(), dave: dave.addr() };
        let sut = B2buaSut::route_by_home(routes(&parties)).with_home(SOUTH, HOME_SOUTH);
        let sut = build(sut).start(&h, "b2bua", HOME_NORTH).await;
        Self { h, alice, bob, carol, dave, sut }
    }

    /// The leak check of the run: alice and dave face north, bob and carol
    /// south.
    pub fn leaks(&self) -> HomeLeaks {
        let north = [self.alice.addr(), self.dave.addr()];
        HomeLeaks::new().network(NORTH, home(HOME_NORTH), &north).network(
            SOUTH,
            home(HOME_SOUTH),
            &[self.bob.addr(), self.carol.addr()],
        )
    }

    /// Wait for the node to reap every call, then assert it reaped them whole,
    /// the leak check and the run's own gates.
    pub async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        self.leaks().assert_clean(&self.h.snapshot_report());
        self.h.finish().await;
    }
}

/// The address `addr` states.
pub(super) fn home(addr: &str) -> SocketAddr {
    addr.parse().expect("a home's address")
}

/// The `(host, port)` the top Via of `via` names.
pub(super) fn via_at(via: &sip_message::header::Via) -> String {
    let (host, port) = via.host_port();
    format!("{host}:{port}")
}

/// The address of every `c=` line of the description `body` (RFC 4566 §5.7).
pub(super) fn connections(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    text.lines().filter_map(|l| l.strip_prefix("c=IN IP4 ")).map(|a| a.trim().to_string()).collect()
}

/// The IP address of the home at `addr`.
pub(super) fn ip_of(addr: &str) -> String {
    home(addr).ip().to_string()
}
