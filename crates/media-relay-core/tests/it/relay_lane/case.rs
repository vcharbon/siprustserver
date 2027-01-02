//! One case of the relay lane: bytes read as commands, datagrams and
//! advances of the clock on a small relay, and after each the invariants.
//! They are read from the core's own reports, never from a second copy of
//! its state: a port has one holder; a datagram is forwarded only between
//! the two sides of a session held, from a source the side hears to an
//! address the relay may send to; what a side was given is what it took and
//! what it dropped, and what it took is what the other side sent and what
//! was dropped for want of a destination or withheld; only a datagram
//! forwarded is activity; an idle session raises a notice on time, and
//! another each inactivity time it stays idle; what a party reports in RTCP,
//! whole or spoiled, stays within its bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use media_relay_core::{
    Component, Direction, DropReason, FarAddress, Notice, RelayConfig, Release, Reported,
    SessionId, SessionReport, Side, SideReport, Source,
};

use super::relay::{Relay, Verdict};

const OWN: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const FIRST_PORT: u16 = 30000;
const PAIRS: u16 = 5;
const PORTS: u16 = PAIRS * 2;
const INACTIVITY: Duration = Duration::from_secs(5);
const SESSIONS: [SessionId; 3] = [SessionId(1), SessionId(2), SessionId(3)];
const SIDES: [Side; 2] = [Side::A, Side::B];
const DIRECTIONS: [Direction; 4] =
    [Direction::SendRecv, Direction::SendOnly, Direction::RecvOnly, Direction::Inactive];

/// Where datagrams come from: two parties of two ports each, a stranger, and
/// what a forged source names: the relay itself, no address, no port.
const SOURCES: [([u8; 4], u16); 8] = [
    ([192, 0, 2, 10], 49170),
    ([192, 0, 2, 10], 49171),
    ([198, 51, 100, 20], 5004),
    ([198, 51, 100, 20], 5005),
    ([192, 0, 2, 99], 49170),
    ([203, 0, 113, 1], 30000),
    ([0, 0, 0, 0], 30001),
    ([198, 51, 100, 20], 0),
];
/// Addresses no datagram may be sent to, the last a group's.
const REFUSED: [([u8; 4], u16); 4] = [
    ([203, 0, 113, 1], 30000),
    ([0, 0, 0, 0], 30001),
    ([198, 51, 100, 20], 0),
    ([224, 0, 0, 1], 5004),
];

/// How many datagrams and commands of a run, or of several, came to each
/// outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub forwarded: u64,
    pub dropped: u64,
    /// Datagrams dropped at a port no session holds.
    pub unheld: u64,
    pub notices: u64,
    /// Sides refused, the range full.
    pub exhausted: u64,
    /// Datagrams that counted as a party's reports.
    pub reported: u64,
}

impl Tally {
    pub fn add(&mut self, other: Tally) {
        self.forwarded += other.forwarded;
        self.dropped += other.dropped;
        self.unheld += other.unheld;
        self.notices += other.notices;
        self.exhausted += other.exhausted;
        self.reported += other.reported;
    }
}

struct Run<'a> {
    input: std::slice::Iter<'a, u8>,
    relay: Relay,
    now: Duration,
    /// The datagrams given to each side held, since it was allocated.
    given: BTreeMap<(SessionId, Side), u64>,
    notified: BTreeMap<SessionId, Duration>,
    tally: Tally,
}

/// Run `data`; an invariant broken panics.
pub fn case(data: &[u8]) -> Tally {
    let config = RelayConfig::new(OWN, FIRST_PORT, PAIRS, INACTIVITY).unwrap();
    let mut run = Run {
        input: data.iter(),
        relay: Relay::new(config),
        now: Duration::ZERO,
        given: BTreeMap::new(),
        notified: BTreeMap::new(),
        tally: Tally::default(),
    };
    while run.step().is_some() {
        run.holders_are_one_each();
        run.every_datagram_is_accounted();
    }
    run.tally
}

impl Run<'_> {
    fn byte(&mut self) -> Option<u8> {
        self.input.next().copied()
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> Option<T> {
        let byte = usize::from(self.byte()?);
        of.get(byte % of.len()).copied()
    }

    fn source(&mut self) -> Option<SocketAddr> {
        self.pick(&SOURCES).map(|(ip, port)| SocketAddr::new(IpAddr::from(ip), port))
    }

    /// An address to state: one refused one time in eight.
    fn address(&mut self) -> Option<SocketAddr> {
        if self.byte()? % 8 != 0 {
            return self.source();
        }
        self.pick(&REFUSED).map(|(ip, port)| SocketAddr::new(IpAddr::from(ip), port))
    }

    /// One command, datagram or advance; `None` once the input is read.
    fn step(&mut self) -> Option<()> {
        match self.byte()? % 16 {
            0 | 1 => self.allocate(),
            2..=4 => self.state(),
            5 => self.release(),
            6 => {
                self.relay.set_aside_next();
                Some(())
            }
            7 => self.advance(),
            _ => self.datagram(),
        }
    }

    fn allocate(&mut self) -> Option<()> {
        let (session, side) = (self.pick(&SESSIONS)?, self.pick(&SIDES)?);
        let before = self.relay.ports_of(session, side);
        let next = self.relay.next_pair();
        let allocated = self.relay.allocate(session, side, self.now).ok();
        assert_eq!(allocated, before.or(next), "its own pair, else the next one");
        if allocated.is_none() {
            self.tally.exhausted += 1;
        } else if before.is_none() {
            self.given.insert((session, side), 0);
        }
        Some(())
    }

    fn state(&mut self) -> Option<()> {
        let (session, side) = (self.pick(&SESSIONS)?, self.pick(&SIDES)?);
        let far = FarAddress {
            rtp: self.address()?,
            rtcp: if self.byte()? % 4 == 0 { None } else { Some(self.address()?) },
            direction: self.pick(&DIRECTIONS)?,
            source: self.pick(&[Source::Stated, Source::Learned])?,
        };
        let before = self.stated(session, side);
        let taken = self.relay.expect_far(session, side, far, self.now).is_ok();
        let kept = if taken { Some(far) } else { before };
        assert_eq!(self.stated(session, side), kept, "stated when taken, kept when refused");
        Some(())
    }

    fn stated(&self, session: SessionId, side: Side) -> Option<FarAddress> {
        self.relay.query(session)?.side(side)?.stated
    }

    fn release(&mut self) -> Option<()> {
        let session = self.pick(&SESSIONS)?;
        let held = self.relay.query(session);
        let expected = held.map_or(Release::NotHeld, |r| Release::Released(Box::new(r)));
        assert_eq!(self.relay.release(session), expected, "its last report");
        assert_eq!(self.relay.query(session), None);
        self.given.retain(|(of, _), _| *of != session);
        self.notified.remove(&session);
        Some(())
    }

    fn datagram(&mut self) -> Option<()> {
        let port = FIRST_PORT + u16::from(self.byte()?) % PORTS;
        let src = self.source()?;
        let (len, drawn) = (self.byte()?, self.byte()?);
        let read = self.now.saturating_sub(Duration::from_millis(u64::from(self.byte()? % 8) * 50));
        let holder = self.holder(port);
        let before = holder.and_then(|(session, _)| self.relay.query(session));
        let verdict = self.relay.on_bytes(port, src, &written(len, drawn), read);
        let Some((session, side)) = holder else {
            assert_eq!(verdict, Verdict::Drop(DropReason::UnknownPort), "no session holds it");
            self.tally.unheld += 1;
            assert_eq!(self.relay.counters().dropped_unknown_port, self.tally.unheld, "counted");
            return Some(());
        };
        *self.given.entry((session, side)).or_default() += 1;
        let after = self.relay.query(session).unwrap();
        let before = before.unwrap();
        self.tally.reported += reports_counted(&before, &after, side);
        match verdict {
            Verdict::Drop(_) => {
                self.tally.dropped += 1;
                assert_eq!(after.last_activity, before.last_activity, "a drop is no activity");
            }
            Verdict::Forward { from, to } => {
                self.tally.forwarded += 1;
                assert_eq!(after.last_activity, before.last_activity.max(read));
                forwarded_as_stated(&after, side, port, src, (from, to));
            }
        }
        Some(())
    }

    fn advance(&mut self) -> Option<()> {
        let passed = u64::from(self.byte()?) * 20;
        self.now += Duration::from_millis(passed);
        for notice in self.relay.poll_inactivity(self.now) {
            let Notice::Inactive { session, idle_since } = notice else {
                panic!("the core lets no session go: {notice:?}");
            };
            let before = self.notified.insert(session, self.now);
            let early = before.is_some_and(|at| at + INACTIVITY > self.now);
            assert!(!early, "{session:?} is notified again early");
            assert!(idle_since + INACTIVITY <= self.now, "{session:?} is notified early");
            self.tally.notices += 1;
        }
        for session in SESSIONS {
            let Some(report) = self.relay.query(session) else { continue };
            let idle = report.last_activity + INACTIVITY <= self.now;
            assert!(report.notified || !idle, "an idle session is notified");
            let due = self.notified.get(&session).is_some_and(|at| *at + INACTIVITY <= self.now);
            assert!(!(idle && due), "a session that stays idle is notified again");
        }
        let next = self.relay.next_deadline();
        assert!(next.is_none_or(|at| at > self.now), "nothing is due after a poll");
        Some(())
    }

    /// The side whose report holds `port`.
    fn holder(&self, port: u16) -> Option<(SessionId, Side)> {
        SESSIONS.iter().flat_map(|session| SIDES.map(|side| (*session, side))).find(|of| {
            let report = self.relay.query(of.0);
            let held = report.as_ref().and_then(|r| r.side(of.1)).map(|s| s.ports.pair);
            held.is_some_and(|ports| ports.rtp == port || ports.rtcp == port)
        })
    }

    fn holders_are_one_each(&self) {
        let mut ports = BTreeSet::new();
        let mut sessions = 0;
        for session in SESSIONS {
            let report = self.relay.query(session);
            sessions += usize::from(report.is_some());
            for side in SIDES {
                let held = report.as_ref().and_then(|r| r.side(side)).map(|s| s.ports.pair);
                assert_eq!(held, self.relay.ports_of(session, side), "the two states agree");
                assert!(held.is_none_or(|p| ports.insert(p.rtp)), "one holder of {held:?}");
            }
        }
        let counters = self.relay.counters();
        assert_eq!(counters.sessions, sessions);
        assert_eq!(counters.free_pairs + ports.len(), usize::from(PAIRS), "held or free");
    }

    fn every_datagram_is_accounted(&self) {
        for (&(session, side), given) in &self.given {
            let report = self.relay.query(session).unwrap();
            let arrived = report.side(side).unwrap().counters;
            let refused = arrived.dropped_strict_source + arrived.dropped_not_stated;
            assert_eq!(*given, arrived.received.packets + refused, "{session:?} {side:?}");
            let sent = report.side(side.other()).map_or(0, |s| s.counters.sent.packets);
            let kept = arrived.dropped_no_destination + arrived.dropped_withheld;
            assert_eq!(arrived.received.packets, sent + kept, "{session:?} {side:?}");
        }
    }
}

/// A datagram: bytes of no meaning, RTP of one of two sources, or the sender report of
/// one with a block on each, whole or with one byte of it spoiled (RFC 3550 §6.4.1).
fn written(len: u8, drawn: u8) -> Vec<u8> {
    let ssrc = [0, 0, 0, 1 + (drawn >> 2) % 2];
    let (kind, types) = (drawn % 4, if drawn >> 7 == 0 { 0 } else { 101 });
    if kind == 0 {
        return vec![0x80; usize::from(len)];
    }
    if kind == 1 {
        let mut packet = vec![0x80, types, 0, len, 0, 0, 0, 160];
        packet.extend(ssrc);
        packet.resize(172, 0xd5);
        return packet;
    }
    let mut report = vec![0x82, 200, 0, 18];
    report.extend(ssrc);
    report.extend([0, 0, 0, 5, 0, 0, 0, 0]);
    report.resize(28, 0);
    for on in [1, 2] {
        report.extend([0, 0, 0, on, drawn, 0, 0, 3, 0, 0, 0, len, 0, 0, drawn, 0]);
        report.extend([0, 5, 0, 0, 0, 0, len, 0]);
    }
    if kind == 3 {
        let at = usize::from(len) % report.len();
        report[at] ^= 1 << (drawn >> 5);
    }
    report
}

/// 1 when the party of `side` said more in `after` than `before`, 0 when nothing of what
/// it said moved; each figure within its bound.
fn reports_counted(before: &SessionReport, after: &SessionReport, side: Side) -> u64 {
    let of = |report: &SessionReport| report.side(side).unwrap().statistics;
    let (was, is) = (of(before).reported(), of(after).reported());
    let samples = |said: Option<Reported>| said.map_or(0, |said| said.samples);
    let more = samples(is) - samples(was);
    let compounds = of(after).received_rtcp.packets - of(before).received_rtcp.packets;
    assert!(more <= 2 * compounds, "a block on each source at most, of RTCP");
    assert!(more > 0 || was == is, "no mean moves with no report counted");
    if let Some(said) = is {
        assert!(said.loss_percent <= 100, "{said:?}");
        assert!(said.jitter_ms.is_none_or(|ms| ms <= 1_000), "{said:?}");
        assert!(said.round_trip_ms.is_none_or(|ms| ms <= 5_000), "{said:?}");
    }
    u64::from(more > 0)
}

/// The datagram from `src` at `port` of `side`, forwarded: from the other
/// side's port of its component, from a source and to an address the two
/// sides' far addresses allow, or hold as learned.
fn forwarded_as_stated(
    report: &SessionReport,
    side: Side,
    port: u16,
    src: SocketAddr,
    (from, to): (u16, SocketAddr),
) {
    let (arrival, departure) = (report.side(side).unwrap(), report.side(side.other()).unwrap());
    let component = if port == arrival.ports.pair.rtp { Component::Rtp } else { Component::Rtcp };
    assert_eq!(from, departure.ports.pair.port(component), "the other side's port");
    assert_eq!(Some(src), far_party(arrival, component), "a source the side hears");
    assert_eq!(Some(to), far_party(departure, component), "where the other party is");
    let refused = to.ip().is_unspecified() || to.ip().is_multicast() || to.ip() == OWN;
    assert!(!refused && to.port() != 0, "an address the relay may send to: {to}");
    let receives = departure.stated.unwrap().direction.receives();
    assert!(component == Component::Rtcp || receives, "RTP to a party that receives");
}

/// Where `side`'s party is on `component`: the source learned, else stated.
fn far_party(side: &SideReport, component: Component) -> Option<SocketAddr> {
    let stated = side.stated.unwrap();
    match component {
        Component::Rtp => side.learned.rtp.or(Some(stated.rtp)),
        Component::Rtcp => side.learned.rtcp.or(stated.rtcp),
    }
}
