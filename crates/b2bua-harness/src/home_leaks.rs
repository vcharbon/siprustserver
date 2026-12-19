//! The leak check of a SUT of several homes (ADR-0080): each home faces a
//! network of its own, and nothing the SUT exchanges with one network leaves
//! from, reaches, or names another network's home, nor carries a caller's
//! identifiers to another network.
//!
//! Each datagram between a home and a party is judged on the party's network,
//! what a home sends on every clause, what a party sends, which states what
//! that party chose, on the socket alone:
//! - **socket**: the home it left from or reached is that network's;
//! - **address**: no other home's address, in its one canonical text (an
//!   IPv4 address as such, an IPv6 one compressed, unbracketed: the text a
//!   leg of that home states), or name, each matched case-sensitive and in
//!   that spelling alone, at a token boundary, in any header or body, read
//!   with every percent-escape decoded (RFC 3261 §25.1), but what a party of
//!   the call wrote, relayed as written (ADR-0080 §2), by its provenance
//!   alone (the `written` module): a header line's value up to its
//!   parameters where a party of the same call sent the node a line of that
//!   name with that value that it originated (no Via line, nor a line a
//!   response echoes of the node's request), and a request line's URI where
//!   it equals a party's Request-URI or Refer-To URI exactly;
//! - **caller**: the Call-ID, From-tag and top Via branch of each caller's
//!   initial INVITE, on any other network than the caller's, appear only
//!   inside this stack's call mark, the Via's `cr` and the Contact's
//!   `callRef` parameter values, the Call-ID also as the tail of a dialled
//!   leg's own, `<n>-<caller's>` (ADR-0059), and the branch nowhere; a
//!   response to a request the party sent that home, on the request's top
//!   Via branch, echoes what that request stated (RFC 3261 §8.2.6.2): an
//!   identifier the request itself carried is no leak in it, and every
//!   other one is.
//!
//! It does not judge a datagram between a home and an address of no
//! network, a port, nor a party address of another network.

mod written;

use std::net::SocketAddr;

use scenario_harness::RunReport;
use sip_message::param_codec::{decode_param, encode_param};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use written::{is_dialled_call_id, Calls, Written, MARK_PARAMS};

/// One home and the parties of the network it faces.
#[derive(Clone, Debug)]
struct Network {
    name: String,
    home: SocketAddr,
    parties: Vec<SocketAddr>,
}

/// The homes of a run and the parties each faces.
#[derive(Clone, Debug, Default)]
pub struct HomeLeaks {
    networks: Vec<Network>,
}

/// What a datagram of the run carried across networks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Leak {
    /// The datagram between a party and a home that is not its network's.
    Socket { at: usize, from: SocketAddr, to: SocketAddr },
    /// The datagram names the home `home` of another network.
    Address { at: usize, home: String, stated: String },
    /// The datagram carries `what` of a caller of another network outside
    /// the call mark.
    Caller { at: usize, what: &'static str, value: String },
}

/// A caller's identifiers, what its initial INVITE minted, and the network
/// it lives on.
struct Caller {
    network: usize,
    call_id: String,
    from_tag: Option<String>,
    branch: Option<String>,
}

impl HomeLeaks {
    /// No home yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The home `name` at `home` faces the parties at `parties`.
    pub fn network(mut self, name: &str, home: SocketAddr, parties: &[SocketAddr]) -> Self {
        self.networks.push(Network { name: name.to_string(), home, parties: parties.to_vec() });
        self
    }

    /// Fail on every leak of `report`'s wire trace, each named.
    pub fn assert_clean(&self, report: &RunReport) {
        let trace: Vec<_> = report.entries().into_iter().map(|e| (e.from, e.to, e.raw)).collect();
        let leaks = self.leaks(&trace);
        assert!(
            leaks.is_empty(),
            "{} leak(s) between the homes' networks: {leaks:#?}",
            leaks.len()
        );
    }

    /// Every leak of `trace`, each datagram its sender, its destination and
    /// its bytes, in send order.
    pub fn leaks(&self, trace: &[(SocketAddr, SocketAddr, Vec<u8>)]) -> Vec<Leak> {
        let callers = self.callers(trace);
        let caller_ids: Vec<&str> = callers.iter().map(|c| c.call_id.as_str()).collect();
        let calls = Calls::of(trace, &caller_ids);
        let written = Written::of(trace, |addr| self.is_home(addr), &calls);
        let mut leaks = Vec::new();
        for (at, (from, to, raw)) in trace.iter().enumerate() {
            let Some((network, home)) = self.judged(*from, *to) else { continue };
            if self.networks[network].home != home {
                leaks.push(Leak::Socket { at, from: *from, to: *to });
            }
            if home != *from {
                continue;
            }
            let text = String::from_utf8_lossy(raw);
            let call = calls.of_datagram(&text);
            let relayed = written.without_party_text(at, call.as_deref(), &text);
            leaks.extend(self.addresses(at, network, &relayed));
            let asked = asking_request(&trace[..at], (*from, *to), raw);
            let unasked = |leak: &Leak| match (leak, &asked) {
                (Leak::Caller { value, .. }, Some(asked)) => !asked.contains(value.as_str()),
                _ => true,
            };
            for caller in callers.iter().filter(|caller| caller.network != network) {
                leaks.extend(caller_leaks(at, caller, raw, &text).into_iter().filter(unasked));
            }
        }
        leaks
    }

    /// The network a datagram between `from` and `to` is judged on, its
    /// party's, and the home it left from or reached; `None` for one no home
    /// sent or took, or whose party is of no network.
    fn judged(&self, from: SocketAddr, to: SocketAddr) -> Option<(usize, SocketAddr)> {
        let (home, party) = if self.is_home(from) { (from, to) } else { (to, from) };
        if !self.is_home(home) {
            return None;
        }
        let network = self.networks.iter().position(|n| n.parties.contains(&party))?;
        Some((network, home))
    }

    /// Whether `addr` is a home of the run.
    fn is_home(&self, addr: SocketAddr) -> bool {
        self.networks.iter().any(|n| n.home == addr)
    }

    /// The address leaks of the datagram `text`, judged on `network`.
    fn addresses(&self, at: usize, network: usize, text: &str) -> Vec<Leak> {
        let text = decode_param(text);
        let others = self.networks.iter().enumerate().filter(|(i, _)| *i != network);
        let mut leaks = Vec::new();
        for (_, other) in others {
            for stated in [other.home.ip().to_string(), other.name.clone()] {
                if contains_token(&text, &stated) {
                    leaks.push(Leak::Address { at, home: other.name.clone(), stated });
                }
            }
        }
        leaks
    }

    /// Each caller of `trace`: a party's INVITE to a home with no To-tag.
    fn callers(&self, trace: &[(SocketAddr, SocketAddr, Vec<u8>)]) -> Vec<Caller> {
        let mut callers = Vec::new();
        for (from, to, raw) in trace {
            let Some((network, _)) = self.judged(*from, *to) else { continue };
            if self.is_home(*from) {
                continue;
            }
            let Ok(SipMessage::Request(req)) = CustomParser::built().parse(raw) else { continue };
            if *req.method() != sip_message::Method::Invite || req.to().tag().is_some() {
                continue;
            }
            callers.push(Caller {
                network,
                call_id: req.call_id().as_str().to_string(),
                from_tag: req.from().tag().map(str::to_string),
                branch: req.top_via().branch().map(str::to_string),
            });
        }
        callers
    }
}

/// The request `raw`, sent from a home to a party, answers, as that party
/// wrote it: the request the party sent that home in `earlier` on the top
/// Via branch of `raw`, when `raw` is a response; else `None`.
fn asking_request(
    earlier: &[(SocketAddr, SocketAddr, Vec<u8>)],
    (home, party): (SocketAddr, SocketAddr),
    raw: &[u8],
) -> Option<String> {
    let Ok(SipMessage::Response(resp)) = CustomParser::built().parse(raw) else { return None };
    let branch = resp.top_via().branch()?;
    earlier.iter().filter(|(from, to, _)| (*from, *to) == (party, home)).find_map(|(_, _, sent)| {
        match CustomParser::built().parse(sent) {
            Ok(SipMessage::Request(req)) if req.top_via().branch() == Some(branch) => {
                Some(String::from_utf8_lossy(sent).into_owned())
            }
            _ => None,
        }
    })
}

/// The caller leaks of one datagram, `raw` as sent and `text` as read: the
/// caller's identifiers as a header's own value, or anywhere outside the
/// mark's parameter values, and its branch anywhere.
fn caller_leaks(at: usize, caller: &Caller, raw: &[u8], text: &str) -> Vec<Leak> {
    let mut leaks = Vec::new();
    let mut leak = |what, value: &str| leaks.push(Leak::Caller { at, what, value: value.into() });
    if let Ok(message) = CustomParser::built().parse(raw) {
        let call_id = message.call_id().as_str();
        if call_id.contains(&caller.call_id) && !is_dialled_call_id(call_id, &caller.call_id) {
            leak("Call-ID header", &caller.call_id);
        }
        let tags = [message.from().tag(), message.to().tag()];
        if let Some(tag) = caller.from_tag.as_deref().filter(|t| tags.contains(&Some(*t))) {
            leak("From or To tag", tag);
        }
        let branches = message.via().iter().filter_map(|via| via.branch()).collect::<Vec<_>>();
        if let Some(branch) = caller.branch.as_deref().filter(|b| branches.contains(b)) {
            leak("Via branch", branch);
        }
    }
    if let Some(branch) = caller.branch.as_deref().filter(|b| text.contains(*b)) {
        leak("branch in the text", branch);
    }
    let unmarked = without_dialled_call_id(&without_mark(text), &caller.call_id);
    let encoded = encode_param(&caller.call_id);
    if unmarked.contains(&caller.call_id) || unmarked.contains(&encoded) {
        leak("Call-ID", &caller.call_id);
    }
    if let Some(tag) = caller.from_tag.as_deref() {
        if contains_token(&unmarked, tag) || contains_token(&unmarked, &encode_param(tag)) {
            leak("From-tag", tag);
        }
    }
    leaks
}

/// `text` without its Call-ID header line when that line states the Call-ID
/// a dialled leg takes from its caller's `caller` ([`is_dialled_call_id`]).
fn without_dialled_call_id(text: &str, caller: &str) -> String {
    text.split_inclusive('\n')
        .filter(|line| {
            let Some((name, value)) = line.split_once(':') else { return true };
            let named = name.trim().eq_ignore_ascii_case("call-id") || name.trim() == "i";
            !(named && is_dialled_call_id(value.trim(), caller))
        })
        .collect()
}

/// `text` with the value of every call-mark parameter removed.
fn without_mark(text: &str) -> String {
    let mut out = text.to_string();
    for param in MARK_PARAMS {
        let mut kept = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(start) = rest.find(param) {
            let value = &rest[start + param.len()..];
            let end = value.find([';', '>', ',', ' ', '\r', '\n', '?']).unwrap_or(value.len());
            kept.push_str(&rest[..start + param.len()]);
            rest = &value[end..];
        }
        kept.push_str(rest);
        out = kept;
    }
    out
}

/// Whether `text` holds `token` with no letter, digit, `.` or `-` on either
/// side: an address or a name, never the part of a longer one.
fn contains_token(text: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let joins = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    text.match_indices(token).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + token.len()..].chars().next();
        !before.is_some_and(joins) && !after.is_some_and(joins)
    })
}

#[cfg(test)]
#[path = "home_leaks_tests.rs"]
mod tests;
