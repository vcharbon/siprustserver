//! A party's transcript as the uncut comparison reads it: the requests it was
//! sent, in delivery order; the responses it was sent, by transaction, each
//! transaction's in delivery order; and the B2BUA's keepalive OPTIONS of each
//! dialog apart, since their timing may shift at a takeover.
//!
//! The identifiers a node draws are named by where they first appear: tags
//! `t1`, `t2`, … and each CSeq as its offset from the lowest one its sender's
//! stream carried, the keepalive OPTIONS between not counted. A survivor that
//! draws its own identifiers where the dead worker would have drawn compares
//! equal, while an identifier that changes inside a dialog does not.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sip_net_testkit::Kind;

use super::observed::Seen;
use crate::keepalive_shift::net_cseq;
use crate::oracle::{request_token, response_token};

/// One datagram of a transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Token {
    pub(super) kind: Kind,
    /// The method its CSeq names.
    pub(super) method: String,
    /// Its CSeq, as an offset in its sender's stream.
    pub(super) cseq: u32,
    /// A request's From and To tags, by name; empty on a response.
    pub(super) from: String,
    pub(super) to: String,
    /// A provisional carrying an RSeq.
    pub(super) reliable: bool,
    /// The Call-ID it carried.
    pub(super) call: String,
    /// The ordinal of its sender's stream among the party's requests' or
    /// responses', by first appearance.
    pub(super) stream: usize,
    /// An expectation's token the run may not deliver.
    pub(super) optional: bool,
    /// Its rank in the party's delivery order, keepalives counted.
    pub(super) at: usize,
    /// When it was delivered, in ms of the run's clock.
    pub(super) ms: u64,
}

impl Token {
    /// The token as a finding shows it.
    pub(super) fn text(&self) -> String {
        match &self.kind {
            Kind::Request(method) => {
                request_token(method.as_str(), self.cseq, &self.from, &self.to)
            }
            Kind::Response(status) => {
                format!("{} {}", response_token(*status, self.cseq), self.method)
            }
        }
    }

    pub(super) fn is_request(&self, method: &str) -> bool {
        matches!(&self.kind, Kind::Request(m) if m.as_str() == method)
    }

    pub(super) fn status(&self) -> Option<u16> {
        match self.kind {
            Kind::Response(status) => Some(status),
            Kind::Request(_) => None,
        }
    }

    pub(super) fn is_unreliable_provisional(&self) -> bool {
        self.status().is_some_and(|s| (100..200).contains(&s)) && !self.reliable
    }

    /// The transaction a response belongs to, as responses are ordered.
    pub(super) fn transaction(&self) -> (usize, u32, &str) {
        (self.stream, self.cseq, &self.method)
    }
}

/// A party's transcript.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Transcript {
    pub(super) requests: Vec<Token>,
    /// Ordered by transaction, each transaction's in delivery order: the
    /// order between transactions is the network's, not the cluster's.
    pub(super) responses: Vec<Token>,
    /// The keepalive OPTIONS of each dialog, by its tag names: how many
    /// copies of each CSeq the party was sent.
    pub(super) keepalives: BTreeMap<(String, String), BTreeMap<u32, usize>>,
}

/// An in-dialog OPTIONS: the B2BUA's keepalive, as no sweep shape has a party
/// send one.
pub(super) fn is_keepalive(s: &Seen) -> bool {
    matches!(&s.kind, Kind::Request(m) if m.as_str() == "OPTIONS") && !s.to_tag.is_empty()
}

impl Transcript {
    /// The transcript of the datagrams `seen`, in delivery order.
    pub(super) fn of(seen: &[Seen]) -> Transcript {
        let mut skipped: HashMap<(&str, &str), BTreeSet<u32>> = HashMap::new();
        let mut first: HashMap<(&str, &str), u32> = HashMap::new();
        for s in seen {
            let key = (s.call_id.as_str(), s.from_tag.as_str());
            if is_keepalive(s) {
                skipped.entry(key).or_default().insert(s.cseq);
            } else {
                first.entry(key).and_modify(|c| *c = (*c).min(s.cseq)).or_insert(s.cseq);
            }
        }
        let mut sent: Vec<(&str, &str)> = Vec::new();
        let mut answered: Vec<(&str, &str)> = Vec::new();
        let mut tags: HashMap<&str, String> = HashMap::new();
        let mut transcript = Transcript::default();
        for (at, s) in seen.iter().enumerate().filter(|(_, s)| !is_keepalive(s)) {
            let key = (s.call_id.as_str(), s.from_tag.as_str());
            let start = first[&key];
            let none = BTreeSet::new();
            let cseq = net_cseq(s.cseq, start, skipped.get(&key).unwrap_or(&none));
            let streams = if let Kind::Request(_) = s.kind { &mut sent } else { &mut answered };
            let stream = streams.iter().position(|k| *k == key).unwrap_or_else(|| {
                streams.push(key);
                streams.len() - 1
            });
            let mut token = Token {
                kind: s.kind.clone(),
                method: s.method.clone(),
                cseq,
                from: String::new(),
                to: String::new(),
                reliable: s.reliable,
                call: s.call_id.clone(),
                stream,
                optional: false,
                at,
                ms: s.ms,
            };
            if let Kind::Request(_) = s.kind {
                token.from = name_of(&s.from_tag, &mut tags);
                token.to = name_of(&s.to_tag, &mut tags);
                transcript.requests.push(token);
            } else {
                transcript.responses.push(token);
            }
        }
        for s in seen.iter().filter(|s| is_keepalive(s)) {
            let dialog = (name_of(&s.from_tag, &mut tags), name_of(&s.to_tag, &mut tags));
            *transcript.keepalives.entry(dialog).or_default().entry(s.cseq).or_default() += 1;
        }
        transcript.order_responses();
        transcript
    }

    /// Order the responses by transaction, each transaction's kept in
    /// delivery order.
    pub(super) fn order_responses(&mut self) {
        self.responses.sort_by(|a, b| a.transaction().cmp(&b.transaction()));
    }
}

/// The name of `tag` in `tags`, given by first appearance; an absent tag has
/// none.
fn name_of<'a>(tag: &'a str, tags: &mut HashMap<&'a str, String>) -> String {
    if tag.is_empty() {
        return String::new();
    }
    let next = tags.len() + 1;
    tags.entry(tag).or_insert_with(|| format!("t{next}")).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(kind: Kind, cseq: u32, method: &str, from: &str, to: &str) -> Seen {
        Seen {
            kind,
            call_id: "c1".into(),
            cseq,
            method: method.into(),
            from_tag: from.into(),
            to_tag: to.into(),
            reliable: false,
            ms: 0,
        }
    }

    fn req(method: &str, cseq: u32, to: &str) -> Seen {
        seen(Kind::Request(method.into()), cseq, method, "b2b", to)
    }

    fn texts(tokens: &[Token]) -> Vec<String> {
        tokens.iter().map(Token::text).collect()
    }

    /// A keepalive OPTIONS takes no CSeq offset of the requests after it, so
    /// a dialog that lost one numbers its BYE as the dialog that sent it.
    #[test]
    fn keepalives_stand_apart_and_take_no_offset() {
        let with = Transcript::of(&[
            req("INVITE", 7, ""),
            req("ACK", 7, "bob"),
            req("OPTIONS", 8, "bob"),
            req("BYE", 9, "bob"),
        ]);
        let without =
            Transcript::of(&[req("INVITE", 7, ""), req("ACK", 7, "bob"), req("BYE", 8, "bob")]);
        assert_eq!(texts(&with.requests), texts(&without.requests));
        assert_eq!(texts(&with.requests)[2], "REQ BYE cseq=1 from=t1 to=t2");
        let dialog = ("t1".to_string(), "t2".to_string());
        assert_eq!(with.keepalives[&dialog], BTreeMap::from([(8, 1)]));
        assert!(without.keepalives.is_empty());
    }

    /// Responses are ordered by transaction: two transactions answered in
    /// either order read alike, a transaction's own responses keep theirs.
    #[test]
    fn responses_are_ordered_by_transaction() {
        let resp = |status: u16, cseq: u32, method: &str| {
            seen(Kind::Response(status), cseq, method, "alice", "")
        };
        let one =
            Transcript::of(&[resp(180, 1, "INVITE"), resp(200, 2, "INFO"), resp(200, 1, "INVITE")]);
        let other =
            Transcript::of(&[resp(200, 2, "INFO"), resp(180, 1, "INVITE"), resp(200, 1, "INVITE")]);
        assert_eq!(texts(&one.responses), texts(&other.responses));
        assert_eq!(
            texts(&one.responses),
            ["RESP 180 cseq=0 INVITE", "RESP 200 cseq=0 INVITE", "RESP 200 cseq=1 INFO"]
        );
        let swapped = Transcript::of(&[resp(200, 1, "INVITE"), resp(180, 1, "INVITE")]);
        assert_eq!(texts(&swapped.responses), ["RESP 200 cseq=0 INVITE", "RESP 180 cseq=0 INVITE"]);
    }
}
