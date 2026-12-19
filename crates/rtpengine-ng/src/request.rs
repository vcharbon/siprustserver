//! The requests a media port sends, each one bencode dictionary of its keys
//! in sorted order (BEP 3), its values strings, integers and lists of
//! strings. A session is one call of the relay: its `call-id` is the
//! session's name, its caller side the tag [`CALLER_TAG`], its callee side
//! the tag [`CALLEE_TAG`].
//!
//! Every `offer` and `answer` carries the flags `port latching` and `strict
//! source` and the key `endpoint-learning`, `off` unless the request states
//! a side whose source the relay learns ([`Learning`]): the relay keeps a
//! flag only for the message that carries it, so a message without them
//! drops them, and keeps the key of the side a message states until another
//! message states that side.

use std::collections::BTreeMap;
use std::net::IpAddr;

/// The tag of a session's caller side: the side facing the a-leg.
pub const CALLER_TAG: &str = "caller";

/// The tag of a session's callee side: the side facing every leg dialled.
pub const CALLEE_TAG: &str = "callee";

/// The flags every `offer` and `answer` carries.
pub const FLAGS: [&str; 2] = ["port latching", "strict source"];

/// How the relay learns the source of the side a request states: the value
/// of its `endpoint-learning` key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Learning {
    /// `off`: the side hears its stated address alone.
    #[default]
    Off,
    /// `heuristic`: the side takes the source that sends to it, a source at
    /// the stated address, then its IP, then its port preferred; with
    /// `strict source`, it holds the source taken once the relay's window
    /// after the message has passed.
    Heuristic,
}

impl Learning {
    /// The key's value.
    pub fn key(self) -> &'static str {
        match self {
            Learning::Off => "off",
            Learning::Heuristic => "heuristic",
        }
    }
}

/// One side of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    Caller,
    Callee,
}

impl Side {
    /// The tag this side has on the relay.
    pub fn tag(self) -> &'static str {
        match self {
            Side::Caller => CALLER_TAG,
            Side::Callee => CALLEE_TAG,
        }
    }

    /// The other side.
    pub fn other(self) -> Side {
        match self {
            Side::Caller => Side::Callee,
            Side::Callee => Side::Caller,
        }
    }
}

/// A value of a request's key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Field {
    Text(String),
    Int(i64),
    Texts(Vec<String>),
}

/// A request: its command and its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    keys: BTreeMap<&'static str, Field>,
}

impl Request {
    fn command(command: &str, call_id: Option<&str>) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert("command", Field::Text(command.to_owned()));
        if let Some(call_id) = call_id {
            keys.insert("call-id", Field::Text(call_id.to_owned()));
        }
        Self { keys }
    }

    fn text(mut self, key: &'static str, value: &str) -> Self {
        self.keys.insert(key, Field::Text(value.to_owned()));
        self
    }

    fn texts(mut self, key: &'static str, values: &[&str]) -> Self {
        let values = values.iter().map(|value| (*value).to_owned()).collect();
        self.keys.insert(key, Field::Texts(values));
        self
    }

    fn int(mut self, key: &'static str, value: i64) -> Self {
        self.keys.insert(key, Field::Int(value));
        self
    }

    fn flagged(self) -> Self {
        self.texts("flags", &FLAGS).text("endpoint-learning", Learning::Off.key())
    }

    /// This `offer` or `answer`, the side it states learned as `learning`
    /// says.
    pub fn learning(self, learning: Learning) -> Self {
        self.text("endpoint-learning", learning.key())
    }

    fn opening(self, placeholder: bool) -> Self {
        if placeholder {
            self.texts("replace", &["zero address"])
        } else {
            self
        }
    }

    /// The `offer` of session `call_id`'s caller side, described by `sdp`;
    /// `interfaces`, the relay interfaces of the caller side then the callee
    /// side; `placeholder`, an opening's description, whose unspecified
    /// address the relay replaces by its own.
    pub fn offer(
        call_id: &str,
        sdp: &str,
        interfaces: Option<[&str; 2]>,
        placeholder: bool,
    ) -> Self {
        let offer = Self::command("offer", Some(call_id))
            .text("from-tag", CALLER_TAG)
            .text("sdp", sdp)
            .flagged()
            .opening(placeholder);
        match interfaces {
            Some(interfaces) => offer.texts("direction", &interfaces),
            None => offer,
        }
    }

    /// The `answer` that states side `side` of session `call_id` as `sdp`
    /// describes it: from the other side's tag to this side's, so the
    /// callee side is stated from the caller's tag and the caller side with
    /// the tags swapped. `placeholder` as for [`Request::offer`].
    pub fn answer(call_id: &str, side: Side, sdp: &str, placeholder: bool) -> Self {
        Self::command("answer", Some(call_id))
            .text("from-tag", side.other().tag())
            .text("to-tag", side.tag())
            .text("sdp", sdp)
            .flagged()
            .opening(placeholder)
    }

    /// This request with `ip` as the address the relay calls back when it
    /// lets the session go on its own timer ([`callback_text`]): the relay
    /// keeps the address the last `offer` or `answer` of the session states,
    /// and one with none changes nothing.
    pub fn with_callback(self, ip: IpAddr) -> Self {
        self.text("xmlrpc-callback", &callback_text(ip))
    }

    /// The `delete` of session `call_id` by its caller tag, at once.
    pub fn delete(call_id: &str) -> Self {
        Self::command("delete", Some(call_id)).text("from-tag", CALLER_TAG).int("delete delay", 0)
    }

    /// The `list` of at most `limit` names of the sessions held.
    pub fn list(limit: u32) -> Self {
        Self::command("list", None).int("limit", i64::from(limit))
    }

    /// The `query` of session `call_id`.
    pub fn query(call_id: &str) -> Self {
        Self::command("query", Some(call_id))
    }

    /// The `ping`.
    pub fn ping() -> Self {
        Self::command("ping", None)
    }

    /// The request's dictionary, bencoded.
    pub fn body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(b'd');
        for (key, field) in &self.keys {
            string(&mut out, key.as_bytes());
            match field {
                Field::Text(text) => string(&mut out, text.as_bytes()),
                Field::Int(n) => {
                    out.push(b'i');
                    out.extend_from_slice(n.to_string().as_bytes());
                    out.push(b'e');
                }
                Field::Texts(texts) => {
                    out.push(b'l');
                    for text in texts {
                        string(&mut out, text.as_bytes());
                    }
                    out.push(b'e');
                }
            }
        }
        out.push(b'e');
        out
    }
}

/// `ip` as the `xmlrpc-callback` key states it: the relay puts the key's
/// text in place of the host of its callback URL, so an IPv4 address is
/// bare, an IPv6 address in brackets, and an IPv4-mapped one its IPv4
/// address.
pub fn callback_text(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// `bytes` as a bencode string.
fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}
