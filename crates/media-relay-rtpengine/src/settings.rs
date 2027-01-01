//! What a host states of the relay it drives: where the relay listens, where
//! the port binds, the media address of each relay interface, and the
//! bounds of every exchange.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// How long at least the relay answers a cookie again from its cache of the
/// reply (rtpengine 26.3.1.5, which turns the cache over at a request 30 s or
/// more after the last turn and keeps the turn before): a retry under the
/// cookie within it is answered, not applied again. Past it the retry may be
/// applied as a new command.
pub const REPLY_CACHE: Duration = Duration::from_secs(30);

/// The relay and the bounds of the port that drives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name of the relay pair the port drives.
    pub pair: String,
    /// The relay's NG control address: requests go to it, and a reply is
    /// read only from it. The relay's RTP timeouts (`--timeout`,
    /// `--silent-timeout`) are longer than the longest ring and the longest
    /// silent hold the deployment allows: past them the relay lets a
    /// session go, and a call still up has no media.
    pub control: SocketAddr,
    /// The address the port's control socket binds: one on the control
    /// network only. A reply is taken from the control address under the
    /// cookie of a request awaiting one, and the protocol authenticates
    /// nothing more: a host that can send from the control address and
    /// learns a cookie in flight can answer that request as it likes (a
    /// grant at a port of its choice, a release, a list), and the requests
    /// that follow it, whose cookies differ by their counter alone.
    pub bind: SocketAddr,
    /// The tag of this instance in every cookie it mints, one per node: 1 to
    /// 16 ASCII letters, digits, `-` and `_`, so the cookie carries it whole.
    pub instance: String,
    /// The relay interface a side is opened on when its `Open` names none:
    /// the relay's default interface.
    pub default_interface: String,
    /// The media address of each relay interface, the default one included:
    /// the address a grant names, since a placeholder's reply names none.
    pub media: BTreeMap<String, IpAddr>,
    /// The waits between the sends of one request: a request is sent once,
    /// then again after each wait while no reply came.
    pub retransmits: Vec<Duration>,
    /// The longest a command waits for its reply, retransmissions included,
    /// before it is answered unreachable. An opening waits for its reply as
    /// long as it is awaited.
    pub send_bound: Duration,
    /// The most names a `list` asks for, 1 to
    /// [`rtpengine_ng::reply::LIST_LIMIT_MAX`]. A reply of that many names
    /// may be cut, and is refused.
    pub list_limit: u32,
    /// The most requests awaiting a reply at once.
    pub pending_max: usize,
    /// The most commands the retry table holds a cookie for.
    pub retry_max: usize,
    /// How long a command's cookie is held for its retries, from its first
    /// send: past the engine's give-up horizon at its default bounds
    /// (`b2bua::anchor::RelayBounds::give_up_horizon`, 37 s). It may be
    /// longer than [`REPLY_CACHE`]: a retry whose reply the relay kept no more
    /// is applied again, as one under a new cookie is, which a far address
    /// and a release bear.
    pub retry_lifetime: Duration,
    /// The most sessions the port remembers granting and not releasing, so
    /// an opening of one again is not counted a grant, and a secured side is
    /// held to its keys; past it the oldest whose media was never secured is
    /// forgotten. Where there is none, an opening with a secured side is
    /// refused: more than the secured calls the relay carries at once.
    pub granted_max: usize,
    /// The address the relay calls back when it lets a session go on its
    /// own timer, stated on every `offer` and `answer`: the IP of the
    /// listener that hears the callback ([`crate::NoticeListener`]). The
    /// relay keeps the last one stated, and its callback URL gives the port
    /// and the path. `None` states none: the relay calls back the source of
    /// the request that opened the session, if its URL asks it to.
    pub callback: Option<IpAddr>,
}

impl Settings {
    /// The relay pair `pair` at `control`, the port bound at `bind`,
    /// cookies tagged `instance`, its default interface `interface` at
    /// `media`; 100, 200 and 400 ms between sends, a command answered
    /// unreachable after 900 ms, lists of up to 1,000 names, 1,024 requests
    /// pending, 4,096 commands in the retry table, each held 40 s, 16,384
    /// sessions remembered granted, no callback address.
    pub fn new(
        pair: impl Into<String>,
        control: SocketAddr,
        bind: SocketAddr,
        instance: impl Into<String>,
        interface: impl Into<String>,
        media: IpAddr,
    ) -> Self {
        let interface = interface.into();
        Self {
            pair: pair.into(),
            control,
            bind,
            instance: instance.into(),
            default_interface: interface.clone(),
            media: BTreeMap::from([(interface, media)]),
            retransmits: vec![
                Duration::from_millis(100),
                Duration::from_millis(200),
                Duration::from_millis(400),
            ],
            send_bound: Duration::from_millis(900),
            list_limit: 1_000,
            pending_max: 1_024,
            retry_max: 4_096,
            retry_lifetime: Duration::from_secs(40),
            granted_max: 16_384,
            callback: None,
        }
    }

    /// These settings with interface `interface` at `media` too.
    pub fn with_interface(mut self, interface: impl Into<String>, media: IpAddr) -> Self {
        self.media.insert(interface.into(), media);
        self
    }

    /// These settings with `ip` as the relay's callback address.
    pub fn with_callback(self, ip: IpAddr) -> Self {
        Self { callback: Some(ip), ..self }
    }

    /// Why these settings cannot drive a relay, if they cannot.
    pub fn refusal(&self) -> Option<String> {
        let mut refusals = Vec::new();
        if self.pair.is_empty() {
            refusals.push("the pair name is empty".to_owned());
        }
        if !rtpengine_ng::cookie::is_tag(&self.instance) {
            refusals.push(format!(
                "the instance tag {:?} is not 1 to {} ASCII letters, digits, '-' or '_'",
                self.instance,
                rtpengine_ng::cookie::MAX_TAG
            ));
        }
        if !self.media.contains_key(&self.default_interface) {
            refusals.push(format!(
                "the default interface {:?} has no media address",
                self.default_interface
            ));
        }
        let unspecified = |ip: &IpAddr| ip.to_canonical().is_unspecified();
        if self.media.values().any(unspecified) {
            refusals.push("a media address is unspecified".to_owned());
        }
        if self.callback.as_ref().is_some_and(unspecified) {
            refusals.push("the callback address is unspecified".to_owned());
        }
        if self.control.port() == 0 || unspecified(&self.control.ip()) {
            refusals.push(format!("the control address {} is no destination", self.control));
        }
        if self.retransmits.iter().any(Duration::is_zero) {
            refusals.push("a wait between sends is zero".to_owned());
        }
        if self.send_bound.is_zero() {
            refusals.push("the send bound is zero".to_owned());
        }
        if self.list_limit == 0 {
            refusals.push("the list limit is zero".to_owned());
        }
        if self.list_limit > rtpengine_ng::reply::LIST_LIMIT_MAX {
            refusals.push(format!(
                "the list limit {} is over {}, the most a whole list reply holds under the \
                 reader's bound",
                self.list_limit,
                rtpengine_ng::reply::LIST_LIMIT_MAX
            ));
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
        if self.granted_max == 0 {
            refusals.push("the bound of the sessions remembered granted is zero".to_owned());
        }
        (!refusals.is_empty()).then(|| refusals.join("; "))
    }
}
