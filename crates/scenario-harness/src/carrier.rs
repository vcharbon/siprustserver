//! What carries the SIP of a run: UDP, or connections when
//! `SCENARIO_TRANSPORT=tcp` replays the scenarios over them.

use sip_net::StreamLimits;
use sip_net_testkit::SimulatedSignalingNetwork;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carrier {
    Udp,
    Connections,
}

impl Carrier {
    /// The carrier the environment asks for.
    fn asked() -> Self {
        match std::env::var("SCENARIO_TRANSPORT").as_deref() {
            Ok("tcp") => Self::Connections,
            Ok("udp") | Err(_) => Self::Udp,
            Ok(other) => panic!("SCENARIO_TRANSPORT is udp or tcp, not {other}"),
        }
    }

    /// [`asked`](Self::asked), except that a run which needs datagrams keeps
    /// UDP and says why.
    pub fn asked_over(net: &SimulatedSignalingNetwork) -> Self {
        Self::asked().unless(net.needs_datagrams())
    }

    /// [`asked`](Self::asked), except on a network the harness did not make:
    /// other sockets may be bound there, which reach UDP only.
    pub fn asked_on_lent_network() -> Self {
        Self::asked().unless(Some("its caller lent the network"))
    }

    fn unless(self, needs_datagrams: Option<&str>) -> Self {
        match needs_datagrams {
            Some(reason) if self == Self::Connections => {
                eprintln!("[harness] this run is kept on UDP: {reason}");
                Self::Udp
            }
            _ => self,
        }
    }

    /// The bounds of every SIP listener of the run, `None` over UDP.
    pub fn stream_limits(self) -> Option<StreamLimits> {
        (self == Self::Connections).then(StreamLimits::default)
    }
}
