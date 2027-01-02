//! A double of the relay's control side, for tests: [`Relay`] reads a request
//! datagram and gives its reply, as rtpengine 26.3.1.5 does, with no socket,
//! clock or media. A caller applies datagrams in the order of its choice.
//!
//! What it keeps to, held against the relay itself wherever [`cases`] are
//! played on both:
//!
//! - a cookie answered is answered again from a cache, unapplied, for 30 s at
//!   least; the cache is turned over at a request 30 s or more after the last
//!   turn, and holds the replies of the turn before;
//! - an `offer` of a call not held makes it, whatever its tags: the sender's
//!   side takes its from-tag, the other side has none, its to-tag unread,
//!   until it sends a message of its own or is stated. An `answer` makes none;
//! - a `delete` that names a tag the call has not leaves the call held and
//!   warns as for a call not held; one that names none ends the call;
//! - a side keeps its port for the call, and its keys until it is asked in
//!   another profile; told one of them, it is described under that one alone;
//! - a WebRTC side keeps its port and its ICE identity until an `offer` states
//!   new credentials of its party, those of an `answer` being passed over. In a
//!   session opened by an `offer` then an `answer`, it gets others once its
//!   party is stated;
//! - its DTLS association is begun anew where its party's fingerprint or
//!   `tls-id` is another, or where an ICE restart states none; a handshake by a
//!   certificate the relay was not told of fails it for good
//!   ([`Relay::handshake`], [`Relay::is_secured`]).
//!
//! A call has two sides: no fork, no branch. It keeps no count, and refuses
//! nothing a port does not send.

use std::collections::BTreeMap;
use std::time::Duration;

use sip_message::sdp_webrtc::Setup;

use crate::bencode::{Dict, Value};
use crate::secured::{described, Profile};
use crate::webrtc::granted;
use crate::{frame, Request, Side};

mod webrtc;

/// How long the relay keeps a turn of its cache of replies, at least.
pub const TURN: Duration = Duration::from_secs(30);
/// The first port a call's sides are given.
const FIRST_PORT: u16 = 30_000;
/// The warning of a `delete` that ended no call.
const NOT_FOUND: &str = "Call-ID not found or tags didn't match";

/// A party's statement the relay took: the session, the side's tag, the
/// description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    pub session: String,
    pub side: String,
    pub sdp: String,
}

/// One side of a call.
#[derive(Debug, Clone)]
struct Held {
    tag: Option<String>,
    port: u16,
    profile: String,
    crypto: Vec<String>,
    agent: Option<webrtc::Agent>,
    /// Its party's last description.
    told: String,
    has_offered: bool,
}

/// The sides of a call: the sender of the offer that made it, then the other.
type Call = [Held; 2];

/// The relay: the calls it holds and the replies it may give again.
#[derive(Debug, Default)]
pub struct Relay {
    calls: BTreeMap<String, Call>,
    replies: BTreeMap<String, Vec<u8>>,
    replies_before: BTreeMap<String, Vec<u8>>,
    turned_at: Duration,
    made: u16,
    drawn: u8,
    agents_drawn: u32,
    stated: Vec<Stated>,
    applied: Vec<String>,
}

impl Relay {
    /// The reply to `datagram`, received at `now`, the time since an origin
    /// the caller keeps; `None` where it is no request.
    pub fn answer(&mut self, now: Duration, datagram: &[u8]) -> Option<Vec<u8>> {
        let request = frame::read(datagram).ok()?;
        if now.saturating_sub(self.turned_at) >= TURN {
            self.replies_before = std::mem::take(&mut self.replies);
            self.turned_at = now;
        }
        let kept = self.replies.get(request.cookie).or(self.replies_before.get(request.cookie));
        if let Some(reply) = kept {
            return Some(reply.clone());
        }
        let reply = frame::write(request.cookie, self.apply(&request.body).as_bytes());
        self.replies.insert(request.cookie.to_owned(), reply.clone());
        Some(reply)
    }

    /// The names of the calls held.
    pub fn held(&self) -> Vec<String> {
        self.calls.keys().cloned().collect()
    }

    /// The statements of a party taken, in order.
    pub fn stated(&self) -> &[Stated] {
        &self.stated
    }

    /// The commands applied, in order, none answered from the cache.
    pub fn applied(&self) -> &[String] {
        &self.applied
    }

    /// The relay lets `session` go on its own, as at one of its timeouts.
    pub fn lose(&mut self, session: &str) {
        self.calls.remove(session);
    }

    /// The last description given of the party of `session`'s side `side`.
    pub fn told(&self, session: &str, side: Side) -> Option<&str> {
        Some(self.side(session, side)?.told.as_str())
    }

    /// The party of `session`'s WebRTC side `side` starts a DTLS handshake
    /// with the certificate of `fingerprint`, an attribute's value; whether the
    /// relay takes it.
    pub fn handshake(&mut self, session: &str, side: Side, fingerprint: &str) -> bool {
        let agent = self.side_mut(session, side).and_then(|side| side.agent.as_mut());
        agent.is_some_and(|agent| agent.handshake(fingerprint))
    }

    /// Whether the DTLS association of `session`'s side `side` stands.
    pub fn is_secured(&self, session: &str, side: Side) -> bool {
        let agent = self.side(session, side).and_then(|side| side.agent.as_ref());
        agent.is_some_and(webrtc::Agent::is_up)
    }

    /// The relay gives `session`'s side `side` another port, and another ICE
    /// identity where it is a WebRTC one.
    pub fn renumber(&mut self, session: &str, side: Side) {
        let [_, Held { port, .. }] = self.sides();
        let mut drawn = self.agents_drawn;
        if let Some(side) = self.side_mut(session, side) {
            side.port = port;
            side.agent = side.agent.take().map(|agent| agent.redrawn(&mut drawn));
        }
        self.agents_drawn = drawn;
    }

    fn side(&self, session: &str, side: Side) -> Option<&Held> {
        let call = self.calls.get(session)?;
        call.iter().find(|held| held.tag.as_deref() == Some(side.tag()))
    }

    fn side_mut(&mut self, session: &str, side: Side) -> Option<&mut Held> {
        let call = self.calls.get_mut(session)?;
        call.iter_mut().find(|held| held.tag.as_deref() == Some(side.tag()))
    }

    fn apply(&mut self, request: &Dict<'_>) -> String {
        let command = text(request, "command").unwrap_or_default();
        let name = text(request, "call-id").unwrap_or_default();
        self.applied.push(command.to_owned());
        match command {
            "offer" | "answer" => self.described(command == "offer", name, request),
            "delete" => self.deleted(name, text(request, "from-tag")),
            "list" => {
                let names: String = self.calls.keys().map(|name| string(name)).collect();
                format!("d5:callsl{names}e6:result2:oke")
            }
            "query" if self.calls.contains_key(name) => "d6:result2:ok4:tagsdee".to_owned(),
            "query" => refused("Unknown call-id"),
            "ping" => "d6:result4:ponge".to_owned(),
            _ => refused("Unrecognized command"),
        }
    }

    /// The reply to an `offer` or an `answer` of `name`: the side it goes to.
    fn described(&mut self, is_offer: bool, name: &str, request: &Dict<'_>) -> String {
        let (from, to) = (text(request, "from-tag"), text(request, "to-tag"));
        let (sender, other) = if is_offer { (from, to) } else { (to, from) };
        let Some(sender) = sender else { return refused("No from-tag in message") };
        let fresh = self.sides();
        let call = match is_offer {
            true => self.calls.entry(name.to_owned()).or_insert_with(|| {
                let [mut own, toward] = fresh.clone();
                own.tag = Some(sender.to_owned());
                [own, toward]
            }),
            false => match self.calls.get_mut(name) {
                Some(call) => call,
                None => return refused("Unknown call-id"),
            },
        };
        let Some([own, toward]) = dialogue(call, sender, other, fresh) else {
            return refused("Invalid dialogue association");
        };
        let sdp = text(request, "sdp").unwrap_or_default();
        let is_placeholder = request.get("replace").is_some();
        let drawn = &mut self.agents_drawn;
        own.told = sdp.to_owned();
        own.has_offered |= is_offer;
        if sdp.contains("\r\na=ice-ufrag:") {
            own.agent.get_or_insert_with(|| webrtc::Agent::new(drawn)).hear(sdp, is_offer, drawn);
        }
        let told = sdp.lines().find_map(|line| line.strip_prefix("a=crypto:"));
        if let Some((tag, _)) = told.and_then(|line| line.split_once(' ')) {
            own.crypto.retain(|line| line.split_once(' ').is_some_and(|(of, _)| of == tag));
        }
        let profile = text(request, "transport protocol").unwrap_or(&toward.profile).to_owned();
        if profile != toward.profile {
            toward.crypto.clear();
            toward.profile = profile;
        }
        if toward.profile == "RTP/SAVP" && toward.crypto.is_empty() {
            for (tag, suite) in (1_u32..).zip(suites(request)) {
                self.drawn = self.drawn.wrapping_add(1);
                toward.crypto.push(format!("{tag} {suite} inline:{}", key(suite, self.drawn)));
            }
        }
        if toward.profile == crate::webrtc::PROFILE {
            toward.agent.get_or_insert_with(|| webrtc::Agent::new(drawn));
        }
        if !is_offer && is_placeholder {
            webrtc::unsettle(own, toward);
        }
        let is_moved = !is_placeholder && own.agent.as_ref().is_some_and(|a| a.is_unsettled);
        let reply = description(toward);
        if is_moved {
            if let Some(side) = [Side::Caller, Side::Callee].into_iter().find(|s| s.tag() == sender)
            {
                self.renumber(name, side);
            }
        }
        if !is_offer && !is_placeholder {
            let side = sender.to_owned();
            self.stated.push(Stated { session: name.to_owned(), side, sdp: sdp.to_owned() });
        }
        format!("d3:sdp{}6:result2:oke", string(&reply))
    }

    /// Two sides of ports no call has, with no tag: the second at the lower.
    fn sides(&mut self) -> Call {
        let port = FIRST_PORT.saturating_add(self.made.saturating_mul(4));
        self.made = self.made.wrapping_add(1);
        let side = |port| Held {
            tag: None,
            port,
            profile: "RTP/AVP".to_owned(),
            crypto: Vec::new(),
            agent: None,
            told: String::new(),
            has_offered: false,
        };
        [side(port.saturating_add(2)), side(port)]
    }

    /// The reply to a `delete` of `name` by `tag`, where it names one.
    fn deleted(&mut self, name: &str, tag: Option<&str>) -> String {
        let is_named = |call: &Call| {
            tag.is_none_or(|tag| call.iter().any(|side| side.tag.as_deref() == Some(tag)))
        };
        if !self.calls.get(name).is_some_and(is_named) {
            return format!("d6:result2:ok7:warning{}e", string(NOT_FOUND));
        }
        let call = self.calls.remove(name).into_iter().flatten();
        let mut tags: Vec<String> = call.map(|side| side.tag.unwrap_or_default()).collect();
        tags.sort();
        let tags: String = tags.iter().map(|tag| format!("{}de", string(tag))).collect();
        format!("d6:result2:ok4:tagsd{tags}ee")
    }
}

/// The side of `call` whose tag is `sender`, then the one the message goes to.
/// A sender the call has not is the side with no tag, where the message names
/// the other; an `other` the call has not is a new side, which gets no tag.
/// `None` where neither is of the call.
fn dialogue<'a>(
    call: &'a mut Call,
    sender: &str,
    other: Option<&str>,
    [_, fresh]: Call,
) -> Option<[&'a mut Held; 2]> {
    let has = |side: &Held, tag: Option<&str>| side.tag.is_some() && side.tag.as_deref() == tag;
    let [first, second] = call;
    let is_second = has(second, Some(sender)) || has(first, other);
    let (own, toward) = if is_second { (second, first) } else { (first, second) };
    let knows_other = has(toward, other);
    if knows_other && own.tag.is_none() {
        own.tag = Some(sender.to_owned());
    }
    if !has(own, Some(sender)) {
        return None;
    }
    if other.is_some() && !knows_other {
        *toward = fresh;
    }
    Some([own, toward])
}

fn text<'a>(request: &Dict<'a>, key: &str) -> Option<&'a str> {
    request.get(key).and_then(Value::as_text)
}

/// The suites `request` has the relay draw keys of, in order.
fn suites<'a>(request: &Dict<'a>) -> Vec<&'a str> {
    let flags = request.get("flags").and_then(Value::as_list).unwrap_or_default();
    let flags = flags.iter().filter_map(Value::as_text);
    flags.filter_map(|flag| flag.strip_prefix("SDES-only-")).collect()
}

fn refused(reason: &str) -> String {
    format!("d12:error-reason{}6:result5:errore", string(reason))
}

fn string(text: &str) -> String {
    format!("{}:{text}", text.len())
}

fn description(side: &Held) -> String {
    let Held { port, profile, crypto, agent, .. } = side;
    let crypto: String = crypto.iter().map(|line| format!("a=crypto:{line}\r\n")).collect();
    let agent = agent.as_ref().filter(|_| profile == crate::webrtc::PROFILE);
    let agent = agent.map(|agent| agent.attributes(*port)).unwrap_or_default();
    format!(
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio {port} {profile} 0 101\r\n\
         c=IN IP4 0.0.0.0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\na=rtcp:{}\r\n{crypto}{agent}",
        port.saturating_add(1)
    )
}

/// The `n`th test key and salt of `suite` in base64, every octet 0 but the
/// first, which is `n`.
fn key(suite: &str, n: u8) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sextet = |at: u8| ALPHABET.get(usize::from(at)).map(|c| char::from(*c)).unwrap_or('A');
    let (zeros, padding) = match suite {
        "AEAD_AES_256_GCM" => (57, "="),
        "AEAD_AES_128_GCM" => (36, "=="),
        _ => (38, ""),
    };
    format!("{}{}{}{padding}", sextet(n >> 2), sextet((n & 3) << 4), "A".repeat(zeros))
}

/// Requests on one call, in the order they are sent, each under the number of
/// its cookie: a number met twice is one datagram sent again.
#[derive(Debug, Clone)]
pub struct Case {
    pub name: &'static str,
    pub requests: Vec<(u32, Vec<u8>)>,
}

/// The cases a relay and its double answer alike, on the call `session`.
pub fn cases(session: &str) -> Vec<Case> {
    const SUITES: [&str; 3] = ["AEAD_AES_256_GCM", "AEAD_AES_128_GCM", "AES_CM_128_HMAC_SHA1_80"];
    let (plain, secured) = (Profile::Avp, Profile::Savp);
    let nobody = |of| crate::secured::of_nobody(of, crate::Direction::SendRecv);
    let asked = |request: Request, toward| request.secured(&SUITES, toward).body();
    let offer = asked(Request::offer(session, &nobody(secured), None, true), plain);
    let within = |side: Side, of, toward| {
        asked(Request::offer_within(session, side, &nobody(of), true), toward)
    };
    let second = within(Side::Callee, plain, secured);
    let answer = Request::answer(session, Side::Callee, &nobody(plain), true).body();
    let [delete, by_caller] =
        [None, Some(crate::request::CALLER_TAG)].map(|tag| delete(session, tag));
    let list = Request::list(1_000).body();
    let case = |name, requests: &[(u32, &Vec<u8>)]| Case {
        name,
        requests: requests.iter().map(|(cookie, body)| (*cookie, (*body).clone())).collect(),
    };
    let renewed = [within(Side::Callee, plain, plain), within(Side::Callee, plain, secured)];
    let [to_plain, to_secured] = &renewed;
    vec![
        case(
            "an opening, a list, a release",
            &[(1, &offer), (2, &second), (3, &list), (4, &delete), (5, &list), (6, &delete)],
        ),
        case(
            "an offer sent again past the release",
            &[(1, &offer), (2, &delete), (1, &offer), (3, &list), (2, &delete)],
        ),
        case(
            "an opening's answer past the release",
            &[(1, &offer), (2, &delete), (3, &answer), (4, &list)],
        ),
        case(
            "a callee's offer past the release, released by the caller's tag then by none",
            &[
                (1, &offer),
                (2, &delete),
                (3, &second),
                (4, &list),
                (5, &by_caller),
                (6, &list),
                (7, &delete),
                (8, &list),
            ],
        ),
        case(
            "an opening released by the caller's tag",
            &[(1, &offer), (2, &second), (3, &by_caller), (4, &list)],
        ),
        case(
            "the caller side's keys renewed",
            &[
                (1, &offer),
                (2, &second),
                (3, to_plain),
                (4, to_secured),
                (5, to_secured),
                (6, &delete),
            ],
        ),
        webrtc::case("a WebRTC side in the caller's place", session, Side::Caller),
        webrtc::case("a WebRTC side in the callee's place", session, Side::Callee),
    ]
}

/// The `delete` of `session` that names `tag`, or none.
fn delete(session: &str, tag: Option<&str>) -> Vec<u8> {
    let tag = tag.map(|tag| format!("8:from-tag{}", string(tag))).unwrap_or_default();
    format!("d7:call-id{}7:command6:delete12:delete delayi0e{tag}e", string(session)).into_bytes()
}

/// The profile of a side described, and the tag and the suite of each key.
pub type SideSaid = (Option<Profile>, Vec<(u32, String)>);

/// What a reply says, but for what each relay draws: its ports and its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub result: Option<String>,
    pub reason: Option<String>,
    pub warning: Option<String>,
    pub side: Option<SideSaid>,
    /// The `setup` of a WebRTC side, described whole.
    pub webrtc: Option<Setup>,
    /// Whether the names listed hold the call's.
    pub lists: Option<bool>,
    /// Whether it carries statistics.
    pub counts: bool,
}

impl Said {
    /// What the reply `datagram` says of the call `session`; `None` where it is
    /// no reply.
    pub fn read(datagram: &[u8], session: &str) -> Option<Self> {
        let reply = frame::read_passing(datagram, crate::reply::NOT_READ).ok()?.body;
        let told = |key: &str| text(&reply, key).map(str::to_owned);
        let side = described(&reply).ok().map(|side| {
            let keys = side.crypto.into_iter().map(|line| (line.tag, line.suite));
            (side.profile, keys.collect())
        });
        let calls = reply.get("calls").and_then(Value::as_list);
        Some(Self {
            result: told("result"),
            reason: told("error-reason"),
            warning: told("warning"),
            side,
            webrtc: granted(&reply).ok().map(|granted| granted.setup),
            lists: calls.map(|calls| calls.iter().any(|name| name.as_text() == Some(session))),
            counts: reply.get("tags").is_some(),
        })
    }
}
