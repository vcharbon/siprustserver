//! Drawn sequences against a model of the learning window written from its
//! rule alone. A case states both sides at 0, each party's source stated or
//! learned, then draws statements of either side (its RTP address changed,
//! its RTCP address changed, its source changed, its direction alone,
//! nothing), datagrams to either side's ports from five sources (one of each
//! rank against the side's stated address of the component, two of rank 0)
//! on RTP and RTCP, each read at the clock's instant or up to a few hundred
//! ms before it, and advances of the clock across and inside the window and
//! to its end. At
//! each datagram the model recomputes from the whole list of the case's
//! events whether the side's port admits it, where it goes on the other side
//! (that side's stated address while it holds no source) and which source the
//! side holds, and the relay must answer the same. `LEARNING_PROPERTY_SEED`
//! replays one case, `LEARNING_PROPERTY_CASES` sets how many run.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use media_relay_core::{
    Component, Direction, DropReason, FarAddress, PortPair, Side, Source, LEARNING_WINDOW,
};

use crate::relay::{Relay, Verdict};
use crate::support::{addr, relay, RTCP_LEN, RTP_LEN, SESSION};

const CASES: u64 = 500;
const STEPS: u64 = 60;

/// The addresses a party's statements and sources draw from.
struct Party {
    /// The RTP addresses its statements draw from.
    rtp: [&'static str; 2],
    /// An RTCP address it may state apart from its RTP port (RFC 3605).
    explicit_rtcp: &'static str,
    /// The IP of its source that shares only the port of the stated address.
    another_ip: IpAddr,
}

const ALICE: Party = Party {
    rtp: ["192.0.2.10:49170", "192.0.2.11:49180"],
    explicit_rtcp: "192.0.2.10:49111",
    another_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
};
const BOB: Party = Party {
    rtp: ["198.51.100.20:5004", "198.51.100.21:5006"],
    explicit_rtcp: "198.51.100.20:5011",
    another_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
};

/// The port of the source that shares only the IP of the stated address.
const ANOTHER_PORT: u16 = 61000;
/// Two sources that share neither with any address a party states.
const STRANGERS: [&str; 2] = ["203.0.113.66:40170", "203.0.113.67:40180"];
const DIRECTIONS: [Direction; 4] =
    [Direction::SendRecv, Direction::SendOnly, Direction::RecvOnly, Direction::Inactive];
const SOURCES: [Source; 3] = [Source::Learned, Source::Learned, Source::Stated];
const ADVANCES_MS: [u64; 5] = [20, 100, 500, 1500, 3000];
/// How long before the clock's instant a datagram is read.
const READ_BEFORE_MS: [u64; 5] = [0, 0, 20, 150, 400];

/// What a party states of its RTCP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rtcp {
    None,
    AboveRtp,
    Explicit,
}

const RTCP_CHOICES: [Rtcp; 3] = [Rtcp::None, Rtcp::AboveRtp, Rtcp::Explicit];

/// What a statement of a party draws from.
#[derive(Debug, Clone, Copy)]
struct Statement {
    rtp: usize,
    rtcp: Rtcp,
    direction: Direction,
    source: Source,
}

impl Statement {
    fn far(self, party: &Party) -> FarAddress {
        let rtp = addr(party.rtp[self.rtp]);
        let rtcp = match self.rtcp {
            Rtcp::None => None,
            Rtcp::AboveRtp => Some(SocketAddr::new(rtp.ip(), rtp.port() + 1)),
            Rtcp::Explicit => Some(addr(party.explicit_rtcp)),
        };
        FarAddress { rtp, rtcp, direction: self.direction, source: self.source }
    }
}

fn party_of(side: Side) -> &'static Party {
    match side {
        Side::A => &ALICE,
        Side::B => &BOB,
    }
}

/// One event of a case, as the relay was given it.
#[derive(Debug, Clone, Copy)]
enum Event {
    /// `side` stated `far` at `at`.
    Stated { side: Side, far: FarAddress, at: Duration },
    /// A datagram from `src` to `side`'s port of `component`, read at `at`.
    Datagram { side: Side, component: Component, src: SocketAddr, at: Duration },
}

/// A splitmix64 stream: the same seed draws the same case.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }

    /// One of `of` other than `not`.
    fn other<T: Copy + PartialEq>(&mut self, of: &[T], not: T) -> T {
        let others: Vec<T> = of.iter().copied().filter(|t| *t != not).collect();
        self.pick(&others)
    }

    fn statement(&mut self) -> Statement {
        Statement {
            rtp: self.below(2),
            rtcp: self.pick(&RTCP_CHOICES),
            direction: self.pick(&DIRECTIONS),
            source: self.pick(&SOURCES),
        }
    }
}

/// The model: the rule of the learning window, over the list of events.
mod model {
    use super::*;

    /// The address `far` states of `component`.
    pub fn stated_of(far: FarAddress, component: Component) -> Option<SocketAddr> {
        match component {
            Component::Rtp => Some(far.rtp),
            Component::Rtcp => far.rtcp,
        }
    }

    /// 3 the same address and port as `stated`, 2 the same IP, 1 the same
    /// port, 0 neither or nothing stated.
    fn rank(src: SocketAddr, stated: Option<SocketAddr>) -> u8 {
        match stated {
            Some(s) if s == src => 3,
            Some(s) if s.ip() == src.ip() => 2,
            Some(s) if s.port() == src.port() => 1,
            _ => 0,
        }
    }

    /// `side`'s far address after `events`.
    fn far(events: &[Event], side: Side) -> FarAddress {
        let last = events.iter().rev().find_map(|e| match e {
            Event::Stated { side: s, far, .. } if *s == side => Some(*far),
            _ => None,
        });
        last.expect("both sides are stated first")
    }

    /// The position after the statement that opened `side`'s window in
    /// force, and that statement's instant: the last of the side's
    /// statements whose RTP address, RTCP address or source differs from the
    /// side's statement before it.
    fn opening(events: &[Event], side: Side) -> (usize, Duration) {
        let hearing = |far: FarAddress| (far.rtp, far.rtcp, far.source);
        let mut opened = (0, Duration::ZERO);
        let mut before: Option<FarAddress> = None;
        for (at_index, event) in events.iter().enumerate() {
            if let Event::Stated { side: s, far, at } = event {
                if *s == side {
                    if before.map(hearing) != Some(hearing(*far)) {
                        opened = (at_index + 1, *at);
                    }
                    before = Some(*far);
                }
            }
        }
        opened
    }

    /// Where a datagram stands against its side's window.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Place {
        /// Read before the statement that opened the window.
        BeforeOpening,
        /// Read before the window's end, and given before any datagram of
        /// the side, of either component, read at or past it.
        Inside,
        /// Any other.
        Past,
    }

    /// `side`'s datagrams given since its window opened, in order, each
    /// with its component, its source and its place.
    fn placed(events: &[Event], side: Side) -> Vec<(Component, SocketAddr, Place)> {
        let (from, opened) = opening(events, side);
        let end = opened + LEARNING_WINDOW;
        let sent: Vec<(Component, SocketAddr, Duration)> = events
            .get(from..)
            .unwrap_or_default()
            .iter()
            .filter_map(|e| match e {
                Event::Datagram { side: s, component, src, at } if *s == side => {
                    Some((*component, *src, *at))
                }
                _ => None,
            })
            .collect();
        let place = |index: usize, at: Duration| {
            let given_before = sent.get(..index).unwrap_or_default();
            if at < opened {
                Place::BeforeOpening
            } else if at < end && given_before.iter().all(|(_, _, read)| *read < end) {
                Place::Inside
            } else {
                Place::Past
            }
        };
        sent.iter().enumerate().map(|(i, (c, src, at))| (*c, *src, place(i, *at))).collect()
    }

    /// The sources of `component` among `placed` at `place`, in order.
    fn sources_at(
        placed: &[(Component, SocketAddr, Place)],
        component: Component,
        place: Place,
    ) -> Vec<SocketAddr> {
        placed.iter().filter(|(c, _, p)| *c == component && *p == place).map(|e| e.1).collect()
    }

    /// The best rank inside the window among `placed`. A datagram the rule
    /// refuses there ranks below one admitted before it, so this is the
    /// best rank admitted too.
    fn best_inside(
        placed: &[(Component, SocketAddr, Place)],
        component: Component,
        stated: Option<SocketAddr>,
    ) -> Option<u8> {
        sources_at(placed, component, Place::Inside).iter().map(|s| rank(*s, stated)).max()
    }

    /// The source held after `placed`: the last inside the window of the best
    /// rank there, else the first past it.
    fn held_after(
        placed: &[(Component, SocketAddr, Place)],
        component: Component,
        stated: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        let best = best_inside(placed, component, stated);
        let inside = sources_at(placed, component, Place::Inside);
        let last_best = inside.iter().rev().find(|s| Some(rank(**s, stated)) == best).copied();
        last_best.or_else(|| sources_at(placed, component, Place::Past).first().copied())
    }

    /// The source `side` holds on `component` after `events`; none on a
    /// side whose source is stated.
    pub fn held(events: &[Event], side: Side, component: Component) -> Option<SocketAddr> {
        let far = far(events, side);
        if far.source == Source::Stated {
            return None;
        }
        held_after(&placed(events, side), component, stated_of(far, component))
    }

    /// Whether `side`'s port of `component` admits a datagram from `src`
    /// read at `at`, given after `events`.
    pub fn admits(
        events: &[Event],
        side: Side,
        component: Component,
        src: SocketAddr,
        at: Duration,
    ) -> bool {
        let far = far(events, side);
        let stated = stated_of(far, component);
        if far.source == Source::Stated {
            return stated == Some(src);
        }
        let mut given = events.to_vec();
        given.push(Event::Datagram { side, component, src, at });
        let mut placed = placed(&given, side);
        let (_, _, place) = placed.pop().expect("the datagram is given last");
        match place {
            Place::BeforeOpening => false,
            Place::Inside => {
                best_inside(&placed, component, stated).is_none_or(|b| rank(src, stated) >= b)
            }
            Place::Past => held_after(&placed, component, stated).is_none_or(|h| h == src),
        }
    }

    /// Where a datagram toward `side`'s party of `component` goes after
    /// `events`: the source the side holds, else its stated address.
    pub fn destination(
        events: &[Event],
        side: Side,
        component: Component,
    ) -> Result<SocketAddr, DropReason> {
        let far = far(events, side);
        let to = held(events, side, component).or_else(|| stated_of(far, component));
        let to = to.ok_or(DropReason::NoDestination)?;
        if component == Component::Rtp && !far.direction.receives() {
            return Err(DropReason::Withheld);
        }
        Ok(to)
    }
}

/// The source of `kind` (0 to 4) for a port of `component` of a side that
/// states `far` with `party`'s addresses: the stated address, its IP, its
/// port, or a stranger.
fn source_of(kind: usize, party: &Party, far: FarAddress, component: Component) -> SocketAddr {
    let stated = model::stated_of(far, component)
        .unwrap_or_else(|| SocketAddr::new(far.rtp.ip(), far.rtp.port() + 1));
    match kind {
        0 => stated,
        1 => SocketAddr::new(stated.ip(), ANOTHER_PORT),
        2 => SocketAddr::new(party.another_ip, stated.port()),
        3 => addr(STRANGERS[0]),
        _ => addr(STRANGERS[1]),
    }
}

/// A case: the relay, its ports, what each side states now, the events
/// given so far and the clock.
struct Case {
    seed: u64,
    relay: Relay,
    a: PortPair,
    b: PortPair,
    statements: [Statement; 2],
    events: Vec<Event>,
    now: Duration,
}

impl Case {
    fn new(seed: u64, alice: Statement, bob: Statement) -> Self {
        let mut relay = relay(4);
        let a = relay.allocate(SESSION, Side::A, Duration::ZERO).unwrap();
        let b = relay.allocate(SESSION, Side::B, Duration::ZERO).unwrap();
        let statements = [alice, bob];
        let mut case =
            Self { seed, relay, a, b, statements, events: Vec::new(), now: Duration::ZERO };
        case.states(Side::A);
        case.states(Side::B);
        case
    }

    fn index(side: Side) -> usize {
        match side {
            Side::A => 0,
            Side::B => 1,
        }
    }

    fn ports(&self, side: Side) -> PortPair {
        match side {
            Side::A => self.a,
            Side::B => self.b,
        }
    }

    /// `side` states what its statement draws now, at the clock's instant.
    fn states(&mut self, side: Side) {
        let far = self.statements[Self::index(side)].far(party_of(side));
        self.relay.expect_far(SESSION, side, far, self.now).unwrap();
        self.events.push(Event::Stated { side, far, at: self.now });
    }

    /// A datagram from the source of `kind` to `side`'s port of `component`,
    /// read `read_before` before the clock's instant, checked against the
    /// model: its verdict, then the source the side holds.
    fn datagram(&mut self, side: Side, component: Component, kind: usize, read_before: Duration) {
        let party = party_of(side);
        let src = source_of(kind, party, self.statements[Self::index(side)].far(party), component);
        let at = self.now.saturating_sub(read_before);
        let expected = if model::admits(&self.events, side, component, src, at) {
            match model::destination(&self.events, side.other(), component) {
                Ok(to) => Verdict::Forward { from: self.ports(side.other()).port(component), to },
                Err(reason) => Verdict::Drop(reason),
            }
        } else {
            Verdict::Drop(DropReason::StrictSource)
        };
        let len = match component {
            Component::Rtp => RTP_LEN,
            Component::Rtcp => RTCP_LEN,
        };
        let verdict = self.relay.on_datagram(self.ports(side).port(component), src, len, at);
        let what = format!("{component:?} from {src} to {side:?} read at {at:?}");
        self.check(verdict, expected, &what);
        self.events.push(Event::Datagram { side, component, src, at });

        let learned = self.relay.query(SESSION).unwrap().side(side).unwrap().learned;
        let reported = match component {
            Component::Rtp => learned.rtp,
            Component::Rtcp => learned.rtcp,
        };
        let held = model::held(&self.events, side, component);
        self.check(reported, held, &format!("the {component:?} source {side:?} holds"));
    }

    /// The clock moved to [`LEARNING_WINDOW`] after the last statement of
    /// either side, when that instant is ahead of it: where a window that
    /// statement opened ends.
    fn advance_to_the_end_of_the_last_statements_window(&mut self) {
        let last = self.events.iter().rev().find_map(|e| match e {
            Event::Stated { at, .. } => Some(*at),
            Event::Datagram { .. } => None,
        });
        let end = last.unwrap_or_default() + LEARNING_WINDOW;
        self.now = self.now.max(end);
    }

    fn check<T: PartialEq + std::fmt::Debug>(&self, actual: T, expected: T, what: &str) {
        assert_eq!(
            actual, expected,
            "learning property seed {} at {:?}, {what}; events {:?}",
            self.seed, self.now, self.events
        );
    }
}

/// Case `seed`: its draws, played and checked at each datagram.
fn run_case(seed: u64) {
    let mut draw = Draw(seed);
    let (alice, bob) = (draw.statement(), draw.statement());
    let mut case = Case::new(seed, alice, bob);
    for _ in 0..STEPS {
        let side = draw.pick(&[Side::A, Side::B]);
        match draw.below(10) {
            0 => {
                let statement = &mut case.statements[Case::index(side)];
                match draw.below(5) {
                    0 => statement.rtp = (statement.rtp + 1) % 2,
                    1 => statement.rtcp = draw.other(&RTCP_CHOICES, statement.rtcp),
                    2 => {
                        let changed =
                            draw.other(&[Source::Stated, Source::Learned], statement.source);
                        statement.source = changed;
                    }
                    3 => statement.direction = draw.other(&DIRECTIONS, statement.direction),
                    _ => {}
                }
                case.states(side);
            }
            1..=6 => {
                let component = draw.pick(&[Component::Rtp, Component::Rtcp]);
                let kind = draw.below(5);
                let read_before = Duration::from_millis(draw.pick(&READ_BEFORE_MS));
                case.datagram(side, component, kind, read_before);
            }
            7 | 8 => case.now += Duration::from_millis(draw.pick(&ADVANCES_MS)),
            _ => case.advance_to_the_end_of_the_last_statements_window(),
        }
    }
}

#[test]
fn a_learned_side_admits_and_holds_as_the_window_rule_states() {
    let one = std::env::var("LEARNING_PROPERTY_SEED").ok().and_then(|s| s.parse::<u64>().ok());
    let cases =
        std::env::var("LEARNING_PROPERTY_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(CASES);
    let seeds: Vec<u64> = one.map_or_else(|| (0..cases).collect(), |seed| vec![seed]);
    for seed in seeds {
        run_case(seed);
    }
}
