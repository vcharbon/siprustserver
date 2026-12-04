//! Calls through one node of two homes (ADR-0077), each home facing a
//! network of its own: north (192.0.2.0/24) and south (198.51.100.0/24).
//! Every scenario ends on the leak check ([`b2bua_harness::home_leaks`]).

mod across;

use std::net::SocketAddr;

use b2bua_harness::home_leaks::HomeLeaks;
use b2bua_harness::{settle_until, B2buaSut, HomeRoutes};
use scenario_harness::{Agent, Harness};

pub(super) const NORTH: &str = "north";
pub(super) const SOUTH: &str = "south";
pub(super) const HOME_NORTH: &str = "192.0.2.10:5060";
pub(super) const HOME_SOUTH: &str = "198.51.100.10:5060";
const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "198.51.100.1:5060";

/// A node whose first home faces north and whose second faces south, alice
/// on the north network and bob on the south one.
pub(super) struct TwoHomes {
    pub h: Harness,
    pub alice: Agent,
    pub bob: Agent,
    pub sut: B2buaSut,
}

impl TwoHomes {
    /// The node of `name`'s run, its calls routed by `routes` of the two
    /// parties' addresses.
    pub async fn start(
        name: &str,
        routes: impl FnOnce(SocketAddr, SocketAddr) -> HomeRoutes,
    ) -> Self {
        let h = Harness::new(name);
        let alice = h.agent("alice", ALICE).await;
        let bob = h.agent("bob", BOB).await;
        let sut = B2buaSut::route_by_home(routes(alice.addr(), bob.addr()))
            .with_home(SOUTH, HOME_SOUTH)
            .start(&h, "b2bua", HOME_NORTH)
            .await;
        Self { h, alice, bob, sut }
    }

    /// The leak check of the run: alice faces north, bob south.
    pub fn leaks(&self) -> HomeLeaks {
        HomeLeaks::new().network(NORTH, home(HOME_NORTH), &[self.alice.addr()]).network(
            SOUTH,
            home(HOME_SOUTH),
            &[self.bob.addr()],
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
