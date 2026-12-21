//! Endpoints for a System-Under-Test: raw binds on the shared,
//! recording-wrapped fabric, each on a `Core` lane.

use std::collections::HashSet;
use std::net::SocketAddr;

use layer_harness::NetworkTag;
use sip_net::{BindUdpOpts, UdpEndpoint};

use super::{Harness, SUT_QUEUE_MAX};

impl Harness {
    /// Bind a **System-Under-Test** endpoint on the shared, recording-wrapped
    /// fabric and register a `Core` lane for it. Returns the raw [`UdpEndpoint`]
    /// and the address the bind was given (port 0 resolved to the OS's port) so
    /// a real SUT (e.g. `sip-proxy`'s `ProxyCore`) can run its own recv loop on
    /// the same network the agents use — every `send_to`/`recv` still flows
    /// through the recorder, so the recording remains the trace. The caller owns
    /// the spawned loop (abort it on drop). This is the seam that lets the harness
    /// drive a real proxy, not just peer-to-peer agents (ADR-0006 → ADR-0009).
    pub async fn bind_sut(
        &self,
        name: impl Into<String>,
        addr: &str,
    ) -> (Box<dyn UdpEndpoint>, SocketAddr) {
        self.bind_sut_with_roles(name, addr, sip_net::all_ua_roles()).await
    }

    /// [`bind_sut`](Self::bind_sut) with explicit bind roles for RFC-rule
    /// subject dispatch: a `ProxyCore` SUT declares `{Proxy}`, a B2BUA SUT
    /// `{Uac, Uas}` (it terminates each leg as a UA — proxy-subject rules like
    /// the strict-route rewrite do not govern it). The roles ride the recorded
    /// `BindAcquire` summary, so the hard gate and the report projection
    /// dispatch rules per endpoint with no extra plumbing.
    pub async fn bind_sut_with_roles(
        &self,
        name: impl Into<String>,
        addr: &str,
        roles: HashSet<sip_net::UaRole>,
    ) -> (Box<dyn UdpEndpoint>, SocketAddr) {
        self.bind_sut_with_opts(name, addr, roles, None).await
    }

    /// [`bind_sut_with_roles`](Self::bind_sut_with_roles) with the SUT's own
    /// arrival-time [`sip_net::PreIngressHook`], run on every datagram with the
    /// bind's live queue depth before it is queued (a SUT's ingress brake).
    pub async fn bind_sut_with_opts(
        &self,
        name: impl Into<String>,
        addr: &str,
        roles: HashSet<sip_net::UaRole>,
        pre_ingress: Option<sip_net::PreIngressHook>,
    ) -> (Box<dyn UdpEndpoint>, SocketAddr) {
        let name = name.into();
        let addr: SocketAddr = addr.parse().unwrap_or_else(|e| panic!("bad addr {addr:?}: {e}"));
        let mut opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX).with_roles(roles);
        if let Some(hook) = pre_ingress {
            opts = opts.with_pre_ingress(hook);
        }
        let ep =
            self.network.bind_udp(opts).await.unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
        let addr = ep.local_addr();
        self.register_lane(addr, name, NetworkTag::Core);
        (ep, addr)
    }
}
