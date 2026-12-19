//! What every party of a run was delivered, each callee role that shares
//! bob's address apart, and the dispositions of the CDRs the call left.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;

use b2bua::cdr::CdrRecord;
use call::{LegDisposition, LegState, TerminationCause};
use scenario_harness::{labelled_prefix_leg_picker, LegInfo, LegPicker};
use sip_net_testkit::{CaptureIndex, Kind, RecordedSipEntry};

use crate::sweep::BOB;

/// One datagram a party observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Seen {
    pub(super) kind: Kind,
    pub(super) call_id: String,
    pub(super) cseq: u32,
    /// The method its CSeq names.
    pub(super) method: String,
    pub(super) from_tag: String,
    pub(super) to_tag: String,
    /// A provisional carrying an RSeq (RFC 3262 §7.1).
    pub(super) reliable: bool,
    /// When it was delivered, in ms of the run's clock.
    pub(super) ms: u64,
}

/// What a CDR says of the call's outcome: why it ended, and where each leg
/// stood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Disposition {
    pub(super) ended: Option<TerminationCause>,
    pub(super) a_leg: LegState,
    pub(super) b_legs: Vec<(LegState, LegDisposition)>,
}

impl Disposition {
    fn of(cdr: &CdrRecord) -> Disposition {
        Disposition {
            ended: cdr.termination.as_ref().map(|t| t.cause),
            a_leg: cdr.a_leg.state,
            b_legs: cdr.b_legs.iter().map(|b| (b.state, b.disposition)).collect(),
        }
    }
}

impl fmt::Display for Disposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ended = self.ended.map_or("-".to_string(), |c| format!("{c:?}"));
        let b_legs: Vec<_> = self.b_legs.iter().map(|(s, d)| format!("{s:?}/{d:?}")).collect();
        write!(f, "ended {ended}; a-leg {:?}; b-legs [{}]", self.a_leg, b_legs.join(", "))
    }
}

/// What every party of a run observed, and the call's CDRs.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    /// Each party's datagrams, in delivery order, each datagram once.
    pub(super) parties: BTreeMap<String, Vec<Seen>>,
    /// The disposition of each CDR the call left, by incarnation.
    pub(super) cdrs: BTreeMap<String, Vec<Disposition>>,
}

impl Observed {
    /// What `parties`, each named with its address, were delivered in
    /// `entries`, and the dispositions of `cdrs`. The callee roles of
    /// `shared`, `(role, prefix)` pairs sharing [`BOB`]'s address, are
    /// parties of their own, named by their role. A datagram byte-identical
    /// to one the party observed before is a rung of its ladder, folded.
    pub fn of(
        entries: Vec<RecordedSipEntry>,
        parties: &[(&str, SocketAddr)],
        shared: &[(&'static str, &'static str)],
        cdrs: &[CdrRecord],
    ) -> Observed {
        let capture = CaptureIndex::new(entries);
        let mut delivered: Vec<_> = capture
            .iter()
            .filter(|(_, e, _)| e.delivered)
            .filter_map(|(_, e, m)| Some((parties.iter().find(|(_, a)| *a == e.to)?, e, m)))
            .collect();
        delivered.sort_by_key(|(_, e, _)| (e.received_ms.unwrap_or(e.sent_ms), e.seq));
        let bob: SocketAddr = BOB.parse().expect("bob's address");
        let mut roles = Roles::new(shared);
        let mut observed = Observed::default();
        let mut earlier: HashSet<(String, &[u8])> = HashSet::new();
        for ((name, addr), entry, m) in delivered {
            let party = match roles.as_mut().filter(|_| *addr == bob) {
                Some(roles) => roles.of(&entry.raw, &m.call_id),
                None => (*name).to_string(),
            };
            if !earlier.insert((party.clone(), &entry.raw)) {
                continue;
            }
            observed.parties.entry(party).or_default().push(Seen {
                kind: m.kind.clone(),
                call_id: m.call_id.clone(),
                cseq: m.cseq,
                method: m.cseq_method.as_str().to_string(),
                from_tag: m.from_tag.clone().unwrap_or_default(),
                to_tag: m.to_tag.clone().unwrap_or_default(),
                reliable: m.rseq.is_some(),
                ms: entry.received_ms.unwrap_or(entry.sent_ms),
            });
        }
        for cdr in cdrs {
            observed.cdrs.entry(cdr.incarnation.clone()).or_default().push(Disposition::of(cdr));
        }
        observed
    }

    /// The statuses `party` was sent for its first INVITE, in delivery
    /// order, each distinct datagram once: the transaction of the first
    /// INVITE response it was delivered.
    pub(crate) fn initial_invite_answers(&self, party: &str) -> Vec<u16> {
        let seen = self.parties.get(party).map_or(&[][..], Vec::as_slice);
        let status = |s: &Seen| match s.kind {
            Kind::Response(status) if s.method == "INVITE" => Some(status),
            _ => None,
        };
        let Some(first) = seen.iter().find(|s| status(s).is_some()) else {
            return Vec::new();
        };
        seen.iter()
            .filter(|s| s.call_id == first.call_id && s.cseq == first.cseq)
            .filter_map(status)
            .collect()
    }

    /// A run whose `party` was sent `statuses` for its INVITE, and nothing
    /// else.
    #[cfg(test)]
    pub(crate) fn with_invite_answers(party: &str, statuses: &[u16]) -> Observed {
        let seen = statuses.iter().map(|&status| Seen {
            kind: Kind::Response(status),
            call_id: "c1".into(),
            cseq: 1,
            method: "INVITE".into(),
            from_tag: "a".into(),
            to_tag: String::new(),
            reliable: false,
            ms: 0,
        });
        let mut observed = Observed::default();
        observed.parties.insert(party.to_string(), seen.collect());
        observed
    }
}

/// The callee role each datagram delivered to bob's shared address belongs
/// to, as the callee group demultiplexes them: an initial INVITE goes to the
/// role whose prefix is the longest of its Request-URI user part, every other
/// datagram to the role whose initial INVITE carried its Call-ID. A datagram
/// no role owns is the shared lane's.
struct Roles {
    pick: LegPicker,
    by_call: HashMap<String, String>,
    lane: String,
}

impl Roles {
    /// The roles of `shared`; `None` when bob's address is bob's alone.
    fn new(shared: &[(&'static str, &'static str)]) -> Option<Roles> {
        let mut names: Vec<&str> = Vec::new();
        for (role, _) in shared {
            if !names.contains(role) {
                names.push(role);
            }
        }
        (!shared.is_empty()).then(|| Roles {
            pick: labelled_prefix_leg_picker(shared.iter().map(|(role, prefix)| (*prefix, *role))),
            by_call: HashMap::new(),
            lane: names.join("+"),
        })
    }

    /// The role owning the datagram `raw` of the call `call_id`.
    fn of(&mut self, raw: &[u8], call_id: &str) -> String {
        if let Some(role) = self.by_call.get(call_id) {
            return role.clone();
        }
        let leg = LegInfo::new(raw);
        if leg.is_initial_invite() {
            let role = (self.pick)(&leg);
            if !role.is_empty() {
                self.by_call.insert(call_id.to_string(), role.clone());
                return role;
            }
        }
        self.lane.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite(user: &str, call_id: &str) -> Vec<u8> {
        format!(
            "INVITE sip:{user}@192.0.2.1 SIP/2.0\r\nCall-ID: {call_id}\r\nFrom: <sip:a@h>;tag=1\r\n\
             To: <sip:{user}@h>\r\nCSeq: 1 INVITE\r\n\r\n"
        )
        .into_bytes()
    }

    fn bye(call_id: &str) -> Vec<u8> {
        format!(
            "BYE sip:x@192.0.2.1 SIP/2.0\r\nCall-ID: {call_id}\r\nFrom: <sip:a@h>;tag=1\r\n\
             To: <sip:x@h>;tag=2\r\nCSeq: 2 BYE\r\n\r\n"
        )
        .into_bytes()
    }

    /// Each leg on the shared address is its role's, by the longest prefix
    /// of its initial INVITE, then by Call-ID; an unowned one is the lane's.
    #[test]
    fn a_shared_address_is_split_by_role() {
        let mut roles = Roles::new(&[("callee", "555"), ("target", "5551")]).unwrap();
        assert_eq!(roles.of(&invite("5551234", "c1"), "c1"), "target");
        assert_eq!(roles.of(&invite("5559", "c2"), "c2"), "callee");
        assert_eq!(roles.of(&bye("c1"), "c1"), "target");
        assert_eq!(roles.of(&bye("c2"), "c2"), "callee");
        assert_eq!(roles.of(&bye("c3"), "c3"), "callee+target");
        assert!(Roles::new(&[]).is_none());
    }
}
