//! A SUT of several homes (ADR-0079): each home a recorded endpoint of its
//! own, on a lane of its own, the core serving every one of them.

use std::net::SocketAddr;

use b2bua::config::{B2buaConfig, ContactHost, Home};
use scenario_harness::{transport_of, Harness};
use sip_message::Transport;
use sip_net::{PreIngressHook, UdpEndpoint};

use crate::{B2buaSut, B2buaSutBuilder};

/// The homes a SUT's builder was given beside its first endpoint: the first
/// home's name, and each further home's name and address in order.
#[derive(Default)]
pub(crate) struct HomeBinds {
    first: Option<String>,
    others: Vec<(String, String)>,
    /// Served after `others`, on endpoints made elsewhere.
    linked: Vec<(Home, Box<dyn UdpEndpoint>)>,
}

/// A SUT's home as bound.
#[derive(Clone)]
pub(crate) struct BoundHome {
    pub name: String,
    pub at: SocketAddr,
    pub transport: Transport,
    /// The outside address of the front proxy it stands for, if any.
    pub contact: Option<(ContactHost, u16)>,
}

/// A SUT's homes as bound, the first first.
pub(crate) type BoundHomes = Vec<BoundHome>;

impl B2buaSutBuilder {
    /// Name the SUT's first home, the one [`start`](Self::start) binds at its
    /// address, `name`: what a route states to dial a leg on it and what a
    /// caller's leg arriving on it is told by. Default: unnamed, the node
    /// states no home.
    pub fn first_home(mut self, name: &str) -> Self {
        self.homes.first = Some(name.to_string());
        self
    }

    /// Serve the further home `name` at `addr`: an endpoint of its own on the
    /// lane `<sut>/<name>`, the core spawned on every home in the order they
    /// were given. Needs [`first_home`](Self::first_home). The ingress brake
    /// holds every home's endpoint, each refusing from its own; the inbound
    /// pace holds the first home's alone.
    pub fn with_home(mut self, name: &str, addr: &str) -> Self {
        self.homes.others.push((name.to_string(), addr.to_string()));
        self
    }

    /// Serve the further home `home` on `endpoint`, the worker's end of a front proxy's
    /// link for one outside address: recorded on the lane `<sut>/<name>`, after every
    /// home of [`with_home`](Self::with_home). Needs [`first_home`](Self::first_home).
    pub fn with_linked_home(mut self, home: Home, endpoint: Box<dyn UdpEndpoint>) -> Self {
        self.homes.linked.push((home, endpoint));
        self
    }
}

impl HomeBinds {
    /// Whether the SUT serves one home.
    pub(crate) fn is_single(&self) -> bool {
        self.others.is_empty()
    }

    /// Bind each further home of the SUT `sut` on `h`'s fabric, in order,
    /// each under the pre-ingress hook `brake` where there is one.
    pub(crate) async fn bind(
        &mut self,
        h: &Harness,
        sut: &str,
        brake: Option<&PreIngressHook>,
    ) -> Vec<(BoundHome, Box<dyn UdpEndpoint>)> {
        assert!(
            (self.others.is_empty() && self.linked.is_empty()) || self.first.is_some(),
            "a SUT of several homes names its first: call first_home"
        );
        let roles = std::collections::HashSet::from([sip_net::UaRole::Uac, sip_net::UaRole::Uas]);
        let mut bound = Vec::new();
        for (name, addr) in &self.others {
            let lane = format!("{sut}/{name}");
            let (endpoint, at) =
                h.bind_sut_with_opts(lane, addr, roles.clone(), brake.cloned()).await;
            let transport = transport_of(&*endpoint);
            let home = BoundHome { name: name.clone(), at, transport, contact: None };
            bound.push((home, endpoint));
        }
        for (Home { name, transport, contact_host, contact_port, .. }, link) in
            self.linked.drain(..)
        {
            let at = link.local_addr();
            let link = h.adopt_sut(format!("{sut}/{name}"), link, &name, roles.clone());
            let contact = contact_host.zip(contact_port);
            bound.push((BoundHome { name, at, transport, contact }, link));
        }
        bound
    }

    /// The homes of a SUT whose first home is bound at `at` over `transport`
    /// and whose further homes are `others`; none when the first is unnamed.
    pub(crate) fn bound(
        &self,
        (at, transport): (SocketAddr, Transport),
        others: Vec<BoundHome>,
    ) -> BoundHomes {
        let Some(name) = self.first.clone() else { return Vec::new() };
        std::iter::once(BoundHome { name, at, transport, contact: None }).chain(others).collect()
    }
}

/// Set `config`'s homes to `homes`, each at its bound address.
pub(crate) fn configure(config: &mut B2buaConfig, homes: &BoundHomes) {
    config.homes = homes
        .iter()
        .map(|BoundHome { name, at, transport, contact }| {
            let ip =
                at.ip().try_into().unwrap_or_else(|refused| panic!("a test's home: {refused}"));
            Home {
                name: name.clone(),
                ip,
                port: at.port(),
                transport: *transport,
                contact_host: contact.as_ref().map(|(host, _)| host.clone()),
                contact_port: contact.as_ref().map(|(_, port)| *port),
                realm: None,
            }
        })
        .collect();
}

impl B2buaSut {
    /// The address the SUT's home `name` is bound at; panics on a name the
    /// SUT was not given.
    pub fn home_addr(&self, name: &str) -> SocketAddr {
        self.homes
            .iter()
            .find(|home| home.name == name)
            .map(|home| home.at)
            .unwrap_or_else(|| panic!("the SUT serves no home named {name:?}"))
    }
}
