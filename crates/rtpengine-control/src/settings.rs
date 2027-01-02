//! Where the relay's control address is, where the channel binds, and the
//! bounds of every exchange.

use std::net::SocketAddr;
use std::time::Duration;

/// The relay and the bounds of the channel toward it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlSettings {
    /// The relay's NG control address: requests go to it, and a reply is
    /// read only from it.
    pub control: SocketAddr,
    /// The address the control socket binds: one on the control network only.
    /// A reply is taken from the control address under the cookie of a request
    /// awaiting one, and the protocol authenticates nothing more: a host that
    /// can send from the control address and learns a cookie in flight can
    /// answer that request as it likes, and the requests that follow it, whose
    /// cookies differ by their counter alone.
    pub bind: SocketAddr,
    /// The tag of this instance in every cookie it mints, one per node: 1 to
    /// 16 ASCII letters, digits, `-` and `_`, so the cookie carries it whole.
    pub instance: String,
    /// The waits between the sends of one request: a request is sent once,
    /// then again after each wait while no reply came.
    pub retransmits: Vec<Duration>,
    /// The longest a request of bounded patience waits for its reply,
    /// retransmissions included.
    pub send_bound: Duration,
    /// The most requests awaiting a reply at once.
    pub pending_max: usize,
    /// The most commands the retry table holds a cookie for.
    pub retry_max: usize,
    /// How long a command's cookie is held for its retries, from its first
    /// send. It may be longer than the relay keeps its reply, 30 s at least
    /// (rtpengine 26.3.1.5): a retry whose reply the relay kept no more is
    /// applied again, as one under a new cookie is.
    pub retry_lifetime: Duration,
}

impl ControlSettings {
    /// The relay at `control`, the channel bound at `bind`, cookies tagged
    /// `instance`; 100, 200 and 400 ms between sends, a request unanswered
    /// after 900 ms, 1,024 requests pending, 4,096 commands in the retry table,
    /// each held 40 s.
    pub fn new(control: SocketAddr, bind: SocketAddr, instance: impl Into<String>) -> Self {
        Self {
            control,
            bind,
            instance: instance.into(),
            retransmits: vec![
                Duration::from_millis(100),
                Duration::from_millis(200),
                Duration::from_millis(400),
            ],
            send_bound: Duration::from_millis(900),
            pending_max: 1_024,
            retry_max: 4_096,
            retry_lifetime: Duration::from_secs(40),
        }
    }

    /// Each reason these settings cannot drive a relay.
    pub fn refusals(&self) -> Vec<String> {
        let mut refusals = Vec::new();
        if !rtpengine_ng::cookie::is_tag(&self.instance) {
            refusals.push(format!(
                "the instance tag {:?} is not 1 to {} ASCII letters, digits, '-' or '_'",
                self.instance,
                rtpengine_ng::cookie::MAX_TAG
            ));
        }
        if self.control.port() == 0 || self.control.ip().to_canonical().is_unspecified() {
            refusals.push(format!("the control address {} is no destination", self.control));
        }
        if self.retransmits.iter().any(Duration::is_zero) {
            refusals.push("a wait between sends is zero".to_owned());
        }
        if self.send_bound.is_zero() {
            refusals.push("the send bound is zero".to_owned());
        }
        if self.pending_max == 0 {
            refusals.push("the pending bound is zero".to_owned());
        }
        if self.retry_max == 0 {
            refusals.push("the retry table bound is zero".to_owned());
        }
        if self.retry_lifetime.is_zero() {
            refusals.push("the retry cookies' lifetime is zero".to_owned());
        }
        refusals
    }
}
