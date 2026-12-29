//! The shared handle to the SIP plane's `Harness`, through which every SUT
//! and party of a failover run binds on the one fabric.

use std::net::SocketAddr;

use scenario_harness::{Agent, Harness};

/// A shared handle to the `scenario_harness::Harness` so a worker can re-bind its
/// SIP endpoint on reboot (`Harness::bind_sut` takes `&self`). The `Harness` holds
/// `Rc`s, so the handle is neither `Send` nor `Sync`: one current-thread test task
/// runs the whole harness and shares the handle among its SUTs by `Arc`. The
/// `Mutex` lets `bind_sut` take the harness out and put it back through `&self`;
/// it is never contended.
pub struct HarnessHandle {
    pub(super) inner: std::sync::Mutex<Option<Harness>>,
    /// What the test did to replication, through the harness or a worker,
    /// that bears on the run's tier.
    pub(super) tampering: crate::windows::tier::Tampering,
    /// What the run's teardown reads: every worker incarnation and limiter.
    pub(super) remains: super::remains::Remains,
}

impl HarnessHandle {
    pub(super) fn new(harness: Harness) -> Self {
        Self {
            inner: std::sync::Mutex::new(Some(harness)),
            tampering: Default::default(),
            remains: Default::default(),
        }
    }

    /// Bind a SUT endpoint on the shared fabric (under a brief lock). The future
    /// is awaited *after* the lock is released so the guard never crosses the
    /// `.await`.
    pub(super) async fn bind_sut(
        &self,
        name: &str,
        addr: &str,
    ) -> (Box<dyn sip_net::UdpEndpoint>, SocketAddr) {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let res = h.bind_sut(name, addr).await;
        *self.inner.lock().unwrap() = Some(h);
        res
    }

    /// [`bind_sut`](Self::bind_sut) with explicit RFC-audit roles (the
    /// dual-face proxy lanes are `{Proxy}`-only so per-UA subject rules do not
    /// judge a face that carries half a relay's stream).
    pub(super) async fn bind_sut_with_roles(
        &self,
        name: &str,
        addr: &str,
        roles: std::collections::HashSet<sip_net::UaRole>,
    ) -> (Box<dyn sip_net::UdpEndpoint>, SocketAddr) {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let res = h.bind_sut_with_roles(name, addr, roles).await;
        *self.inner.lock().unwrap() = Some(h);
        res
    }

    /// The network every bind of the run is made on.
    pub(super) fn network(&self) -> std::sync::Arc<dyn sip_net::SignalingNetwork> {
        let h = self.inner.lock().unwrap();
        h.as_ref().expect("harness taken (already finished?)").signalling()
    }

    /// `endpoint`, a SUT's not bound here, recorded on the lane `addr#label`.
    pub(super) fn adopt_sut(
        &self,
        name: &str,
        endpoint: Box<dyn sip_net::UdpEndpoint>,
        label: &str,
        roles: std::collections::HashSet<sip_net::UaRole>,
    ) -> Box<dyn sip_net::UdpEndpoint> {
        let h = self.inner.lock().unwrap();
        let h = h.as_ref().expect("harness taken (already finished?)");
        h.adopt_sut(name, endpoint, label, roles)
    }

    /// Bind a named UA on the shared fabric (alice/bob), under a brief lock.
    pub(super) async fn agent(&self, name: &str, addr: &str) -> Agent {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let a = h.agent(name, addr).await;
        *self.inner.lock().unwrap() = Some(h);
        a
    }

    /// [`agent`](Self::agent) with explicit RFC-audit roles.
    pub(super) async fn agent_with_roles(
        &self,
        name: &str,
        addr: &str,
        roles: std::collections::HashSet<sip_net::UaRole>,
    ) -> Agent {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let a = h.agent_with_roles(name, addr, roles).await;
        *self.inner.lock().unwrap() = Some(h);
        a
    }

    /// A scripted proxy bound on the shared fabric (under a brief lock).
    pub(super) async fn proxy(&self, name: &str, addr: &str) -> scenario_harness::Proxy {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let p = h.proxy(name, addr).await;
        *self.inner.lock().unwrap() = Some(h);
        p
    }

    /// A callee group bound on the shared fabric (under a brief lock).
    pub(super) async fn callee_group(
        &self,
        addr: &str,
        callees: &[(&str, &str)],
    ) -> scenario_harness::CalleeGroup {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let mut group = h.callee_group(addr);
        for (name, prefix) in callees {
            group = group.callee(*name, *prefix);
        }
        let built = group.build().await;
        *self.inner.lock().unwrap() = Some(h);
        built
    }

    /// [`agent`](Self::agent) with a pre-ingress hook on the UA's bind.
    pub(super) async fn agent_with_pre_ingress(
        &self,
        name: &str,
        addr: &str,
        hook: sip_net::PreIngressHook,
    ) -> Agent {
        let h = self.inner.lock().unwrap().take().expect("harness taken (already finished?)");
        let a = h.agent_with_pre_ingress(name, addr, hook).await;
        *self.inner.lock().unwrap() = Some(h);
        a
    }

    /// The recording decorator handle — clones it out under a brief lock so a
    /// caller can read its append-only signaling channel + recorder snapshot
    /// (for the RFC audit AND the unified report) without taking or consuming
    /// the harness.
    pub(super) fn recording(&self) -> sip_net_testkit::RecordingSignalingNetwork {
        let g = self.inner.lock().unwrap();
        g.as_ref().expect("harness taken (already finished?)").recording()
    }
}
