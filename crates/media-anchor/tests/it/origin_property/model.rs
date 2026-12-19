//! What the parties of a drawn call write and what the test holds of every
//! description the B2BUA sends them: the draw, each party's own session, and
//! the ledger that judges each received description against the last one
//! received on the same dialog.

use std::collections::BTreeMap;

/// A splitmix64 stream: the same seed draws the same case.
pub struct Draw(pub u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    pub fn chance(&mut self, in_: u64, of: u64) -> bool {
        self.below(of) < in_
    }

    /// What a party does to its next `o=` line: four times in ten nothing;
    /// else a change of one identity field, or, where `versions` is set, a
    /// version that does not follow its description or that no reader
    /// accepts.
    pub fn mutation(&mut self, versions: bool) -> Mutation {
        let kinds = if versions { 12 } else { 8 };
        match self.below(kinds) {
            0 => Mutation::Username,
            1 => Mutation::Address,
            2 => Mutation::SessionId,
            3 => Mutation::AddressType,
            8 => Mutation::VersionJumps,
            9 => Mutation::VersionStays,
            10 => Mutation::VersionGoesBack,
            11 => Mutation::Unreadable,
            _ => Mutation::None,
        }
    }
}

/// A deviation of a party's `o=` line from the continuation of its own
/// session (RFC 3264 §8, RFC 4566 §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutation {
    None,
    Username,
    Address,
    /// The username and the address at once.
    UsernameAndAddress,
    SessionId,
    AddressType,
    /// The version five above the last one.
    VersionJumps,
    /// The version of the last one on a changed description.
    VersionStays,
    /// The version one below the last one.
    VersionGoesBack,
    /// A version past 64 bits (RFC 3264 §5): a line no reader accepts. The
    /// party's own count goes on as if it had written the next version.
    Unreadable,
}

impl Mutation {
    pub fn deviates(self) -> bool {
        self != Mutation::None
    }
}

/// One party's own session: what its next description states.
pub struct Party {
    pub user: String,
    pub session_id: u64,
    version: u64,
    origin_ip: String,
    ipv6: bool,
    media_ip: &'static str,
    port: u16,
    last: Option<String>,
    /// The sess-ids this party has written.
    pub session_ids: Vec<u64>,
    /// The usernames this party has written.
    pub users: Vec<String>,
    /// This party deviated from its own session at least once: a description
    /// after its first one on a dialog states another identity, or a version
    /// RFC 3264 §8 does not allow.
    pub deviated: bool,
    /// This party wrote a version no reader accepts: the audit judges no such
    /// line, and the party's next description it judges against the last
    /// line it read, which a party's own count may have passed.
    pub unreadable: bool,
}

impl Party {
    pub fn new(user: &str, session_id: u64, media_ip: &'static str, port: u16) -> Self {
        Self {
            user: user.to_string(),
            session_id,
            version: session_id,
            origin_ip: media_ip.to_string(),
            ipv6: false,
            media_ip,
            port,
            last: None,
            session_ids: vec![session_id],
            users: vec![user.to_string()],
            deviated: false,
            unreadable: false,
        }
    }

    /// The party's next description: its stream moved two ports up where
    /// `moves`, in `direction`, its `o=` line the next version of its session
    /// as RFC 3264 §8 states it, then `mutation` applied.
    pub fn describe(&mut self, moves: bool, direction: &str, mutation: Mutation) -> String {
        if moves {
            self.port = self.port.wrapping_add(2);
        }
        let rest = format!(
            "s=-\r\nc=IN IP4 {}\r\nt=0 0\r\nm=audio {} RTP/AVP 0\r\na={direction}\r\n",
            self.media_ip, self.port
        );
        let changed = self.last.as_deref() != Some(rest.as_str());
        let mutation = if self.last.is_none() { Mutation::None } else { mutation };
        let before = self.version;
        match mutation {
            Mutation::Username => self.user = format!("{}-{}", self.user, self.users.len()),
            Mutation::Address => self.origin_ip = format!("192.0.2.{}", 100 + self.users.len()),
            Mutation::UsernameAndAddress => {
                self.user = format!("{}-{}", self.user, self.users.len());
                self.origin_ip = format!("192.0.2.{}", 100 + self.users.len());
            }
            Mutation::SessionId => self.session_id = self.session_id.wrapping_add(1000),
            Mutation::AddressType => {
                self.ipv6 = !self.ipv6;
                self.origin_ip =
                    if self.ipv6 { "2001:db8::10".into() } else { self.media_ip.into() };
            }
            _ => {}
        }
        self.version = match mutation {
            Mutation::VersionJumps => self.version + 5,
            Mutation::VersionStays => self.version,
            Mutation::VersionGoesBack => self.version.saturating_sub(1),
            _ if changed || self.last.is_none() || mutation.deviates() => self.version + 1,
            _ => self.version,
        };
        let follows = self.version == before + 1 || (self.version == before && !changed);
        let identity = !matches!(
            mutation,
            Mutation::None
                | Mutation::VersionJumps
                | Mutation::VersionStays
                | Mutation::VersionGoesBack
                | Mutation::Unreadable
        );
        let unreadable = mutation == Mutation::Unreadable;
        self.deviated |= self.last.is_some() && (identity || !follows);
        self.unreadable |= unreadable;
        self.session_ids.push(self.session_id);
        self.users.push(self.user.clone());
        self.last = Some(rest.clone());
        let version =
            if unreadable { "99999999999999999999".to_string() } else { self.version.to_string() };
        self.origin_with(&version, &rest)
    }

    /// The party's capabilities, as a failure final carries them (RFC 3261
    /// §21.4.26): its last description under its current origin, no step of
    /// its session.
    pub fn capabilities(&self) -> String {
        let rest = self.last.clone().unwrap_or_default();
        self.origin_with(&self.version.to_string(), &rest)
    }

    fn origin_with(&self, version: &str, rest: &str) -> String {
        let addrtype = if self.ipv6 { "IP6" } else { "IP4" };
        format!(
            "v=0\r\no={} {} {version} IN {addrtype} {}\r\n{rest}",
            self.user, self.session_id, self.origin_ip
        )
    }
}

/// How the ledger judges the version of a description against the last one
/// received on its dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Versions {
    /// RFC 3264 §8: one up where it changed, one up or the same where it did
    /// not.
    Rfc,
    /// One up exactly where it changed, the same where it did not.
    Exact,
}

/// The origin every description on a dialog must state where the B2BUA
/// owns it: its username and address, and the sess-ids it must not take.
pub struct Owned {
    pub user: String,
    pub address: String,
    pub foreign_ids: Vec<u64>,
}

/// One received description's `o=` identity and version, and its lines but
/// the `o=` one.
struct Seen {
    identity: String,
    version: u64,
    rest: String,
}

fn seen(body: &[u8]) -> Seen {
    let text = String::from_utf8_lossy(body).into_owned();
    let o = text
        .split("\r\n")
        .find_map(|l| l.strip_prefix("o="))
        .unwrap_or_else(|| panic!("a description without an o= line: {text:?}"));
    let fields: Vec<&str> = o.split(' ').collect();
    assert_eq!(fields.len(), 6, "an o= line of six fields: {o:?}");
    let version = fields[2].parse().unwrap_or_else(|_| panic!("a decimal version: {o:?}"));
    let identity = format!("{} {} {} {} {}", fields[0], fields[1], fields[3], fields[4], fields[5]);
    let rest = text.split("\r\n").filter(|l| !l.starts_with("o=")).collect::<Vec<_>>().join("\n");
    Seen { identity, version, rest }
}

/// Every description a party received from the B2BUA, by dialog, in order.
#[derive(Default)]
pub struct Ledger {
    dialogs: BTreeMap<(String, String), Vec<Seen>>,
    /// The descriptions judged.
    pub judged: usize,
    /// The descriptions judged against an earlier one on their dialog that
    /// changed, and that did not.
    pub changed: usize,
    pub repeated: usize,
    /// The bodies judged outside any exchange.
    pub outside: usize,
}

impl Ledger {
    /// Judge `body`, received by `party` on its dialog `dialog`, against the
    /// last one that dialog received: the same identity, the version as
    /// `versions` asks; under `owned`, the origin the B2BUA owns.
    pub fn received(
        &mut self,
        party: &str,
        dialog: &str,
        body: &[u8],
        versions: Versions,
        owned: Option<&Owned>,
    ) {
        if body.is_empty() {
            return;
        }
        let now = seen(body);
        let context = format!("{party} on {dialog}: {}", String::from_utf8_lossy(body));
        if let Some(owned) = owned {
            let fields: Vec<&str> = now.identity.split(' ').collect();
            assert_eq!(fields[0], owned.user, "the B2BUA's own username, {context}");
            assert_eq!(fields[4], owned.address, "the B2BUA's own address, {context}");
            let id: u64 = fields[1].parse().expect("a numeric sess-id (RFC 4566 §5.2)");
            assert!(!owned.foreign_ids.contains(&id), "a sess-id of the B2BUA's own, {context}");
            assert!(id <= i64::MAX as u64, "a sess-id a signed 64-bit integer holds (RFC 3264 §5)");
        }
        let key = (party.to_string(), dialog.to_string());
        let stream = self.dialogs.entry(key).or_default();
        if let Some(before) = stream.last() {
            assert_eq!(now.identity, before.identity, "one session a dialog, {context}");
            let changed = now.rest != before.rest;
            match changed {
                true => self.changed += 1,
                false => self.repeated += 1,
            }
            let step = now.version.checked_sub(before.version);
            let fits = match (versions, changed) {
                (_, true) => step == Some(1),
                (Versions::Rfc, false) => matches!(step, Some(0 | 1)),
                (Versions::Exact, false) => step == Some(0),
            };
            assert!(
                fits,
                "version {} after {} on a description that {} ({versions:?}), {context}",
                now.version,
                before.version,
                if changed { "changed" } else { "did not change" },
            );
        } else if owned.is_some() {
            assert!(now.version < (1 << 62) - 1, "a first version below 2^62-1 (RFC 3264 §5)");
        }
        stream.push(now);
        self.judged += 1;
    }

    /// Judge `body`, received by `party` on its dialog `dialog` outside any
    /// offer/answer exchange (a failure final's capabilities): no step of the
    /// session. Under `owned` it states the dialog's current origin, its
    /// version that of the last description there; else it is the author's
    /// and judged nowhere.
    pub fn outside(&mut self, party: &str, dialog: &str, body: &[u8], owned: Option<&Owned>) {
        if body.is_empty() || owned.is_none() {
            return;
        }
        let now = seen(body);
        let context = format!("{party} on {dialog}: {}", String::from_utf8_lossy(body));
        let key = (party.to_string(), dialog.to_string());
        let before = self.dialogs.get(&key).and_then(|s| s.last()).expect("a session to stand in");
        assert_eq!(now.identity, before.identity, "the dialog's current origin, {context}");
        assert_eq!(now.version, before.version, "a version no step moves, {context}");
        self.outside += 1;
    }
}
