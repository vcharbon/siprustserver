//! Drawn sequences against a model of the learning window written from its
//! rule alone. A case draws statements of bob's side (its RTP address
//! changed, its RTCP address changed, its source changed, its direction
//! alone, nothing), alice's direction, datagrams to bob's ports from five
//! sources (one of each rank against his stated address of the component,
//! two of rank 0) on RTP and RTCP, and advances of the clock across and
//! inside the window. At each datagram the model recomputes from the whole
//! list of the case's events whether bob's port admits it, where alice's
//! next datagram of that component goes and which source bob's side holds,
//! and the relay must answer the same. `LEARNING_PROPERTY_SEED` replays one
//! case, `LEARNING_PROPERTY_CASES` sets how many run.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use media_relay_core::{
    Component, Direction, DropReason, FarAddress, PortPair, Relay, Side, Source, Verdict,
    LEARNING_WINDOW,
};

use crate::support::{addr, relay, state, ALICE, ALICE_RTCP, RTCP_LEN, RTP_LEN, SESSION};

const CASES: u64 = 500;
const STEPS: u64 = 60;

/// The RTP addresses bob's statements draw from.
const BOB_RTP: [&str; 2] = ["198.51.100.20:5004", "198.51.100.21:5006"];
/// An RTCP address bob may state apart from his RTP port (RFC 3605).
const BOB_EXPLICIT_RTCP: &str = "198.51.100.20:5011";
/// The IP of the source that shares only the port of the stated address.
const ANOTHER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
/// The port of the source that shares only the IP of the stated address.
const ANOTHER_PORT: u16 = 61000;
/// Two sources that share neither with any address bob states.
const STRANGERS: [&str; 2] = ["203.0.113.66:49170", "203.0.113.67:49180"];
const DIRECTIONS: [Direction; 4] =
    [Direction::SendRecv, Direction::SendOnly, Direction::RecvOnly, Direction::Inactive];
const ADVANCES_MS: [u64; 4] = [20, 500, 1500, 3000];

/// What bob states of his RTCP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rtcp {
    None,
    AboveRtp,
    Explicit,
}

const RTCP_CHOICES: [Rtcp; 3] = [Rtcp::None, Rtcp::AboveRtp, Rtcp::Explicit];

/// What a statement of bob's draws from.
#[derive(Debug, Clone, Copy)]
struct Bob {
    rtp: usize,
    rtcp: Rtcp,
    direction: Direction,
    source: Source,
}

impl Bob {
    fn far(self) -> FarAddress {
        let rtp = addr(BOB_RTP[self.rtp]);
        let rtcp = match self.rtcp {
            Rtcp::None => None,
            Rtcp::AboveRtp => Some(SocketAddr::new(rtp.ip(), rtp.port() + 1)),
            Rtcp::Explicit => Some(addr(BOB_EXPLICIT_RTCP)),
        };
        FarAddress { rtp, rtcp, direction: self.direction, source: self.source }
    }
}

/// One event of a case, as the relay was given it.
#[derive(Debug, Clone, Copy)]
enum Event {
    /// Bob's side stated `far` at `at`.
    Bob { far: FarAddress, at: Duration },
    /// Alice's side stated at her address, her party stating `direction`.
    Alice(Direction),
    /// A datagram from `src` to bob's port of `component` at `at`.
    Datagram { component: Component, src: SocketAddr, at: Duration },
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
    pub fn rank(src: SocketAddr, stated: Option<SocketAddr>) -> u8 {
        match stated {
            Some(s) if s == src => 3,
            Some(s) if s.ip() == src.ip() => 2,
            Some(s) if s.port() == src.port() => 1,
            _ => 0,
        }
    }

    /// Bob's far address after `events`.
    pub fn bob(events: &[Event]) -> FarAddress {
        let last = events.iter().rev().find_map(|e| match e {
            Event::Bob { far, .. } => Some(*far),
            _ => None,
        });
        last.expect("bob is stated first")
    }

    /// Alice's direction after `events`.
    pub fn alice(events: &[Event]) -> Direction {
        let last = events.iter().rev().find_map(|e| match e {
            Event::Alice(direction) => Some(*direction),
            _ => None,
        });
        last.unwrap_or(Direction::SendRecv)
    }

    /// The position after the statement that opened bob's window in force,
    /// and that statement's instant: the last of bob's statements whose RTP
    /// address, RTCP address or source differs from the statement before it.
    fn opening(events: &[Event]) -> (usize, Duration) {
        let hearing = |far: FarAddress| (far.rtp, far.rtcp, far.source);
        let mut opened = (0, Duration::ZERO);
        let mut before: Option<FarAddress> = None;
        for (at_index, event) in events.iter().enumerate() {
            if let Event::Bob { far, at } = event {
                if before.map(hearing) != Some(hearing(*far)) {
                    opened = (at_index + 1, *at);
                }
                before = Some(*far);
            }
        }
        opened
    }

    /// Bob's datagrams of `component` since his window opened, each with
    /// its instant, in order; and the window's end.
    fn since_opening(
        events: &[Event],
        component: Component,
    ) -> (Vec<(SocketAddr, Duration)>, Duration) {
        let (from, opened) = opening(events);
        let sent = events
            .get(from..)
            .unwrap_or_default()
            .iter()
            .filter_map(|e| match e {
                Event::Datagram { component: c, src, at } if *c == component => Some((*src, *at)),
                _ => None,
            })
            .collect();
        (sent, opened + LEARNING_WINDOW)
    }

    /// The best rank sent inside the window among `sent`. A datagram the
    /// rule refuses ranks below one admitted before it, so this is the best
    /// rank admitted too.
    fn best_inside(
        sent: &[(SocketAddr, Duration)],
        end: Duration,
        stated: Option<SocketAddr>,
    ) -> Option<u8> {
        sent.iter().filter(|(_, at)| *at < end).map(|(src, _)| rank(*src, stated)).max()
    }

    /// The source bob's side holds on `component` after `events`, when his
    /// source is learned: the last source inside the window of the best
    /// rank sent there, else the first source after the window.
    pub fn held(events: &[Event], component: Component) -> Option<SocketAddr> {
        let far = bob(events);
        if far.source == Source::Stated {
            return None;
        }
        let stated = stated_of(far, component);
        let (sent, end) = since_opening(events, component);
        let best = best_inside(&sent, end, stated);
        let inside = sent.iter().rev().filter(|(_, at)| *at < end);
        let last_best = inside.map(|(src, _)| *src).find(|src| Some(rank(*src, stated)) == best);
        last_best.or_else(|| sent.iter().find(|(_, at)| *at >= end).map(|(src, _)| *src))
    }

    /// Whether bob's port of `component` admits a datagram from `src` at
    /// `at`, after `events`.
    pub fn admits(events: &[Event], component: Component, src: SocketAddr, at: Duration) -> bool {
        let far = bob(events);
        let stated = stated_of(far, component);
        if far.source == Source::Stated {
            return stated == Some(src);
        }
        let (sent, end) = since_opening(events, component);
        if at < end {
            return best_inside(&sent, end, stated).is_none_or(|best| rank(src, stated) >= best);
        }
        held(events, component).is_none_or(|held| held == src)
    }

    /// Where alice's datagram of `component` goes after `events`.
    pub fn alice_reaches(events: &[Event], component: Component) -> Result<SocketAddr, DropReason> {
        let far = bob(events);
        let to = held(events, component).or_else(|| stated_of(far, component));
        let to = to.ok_or(DropReason::NoDestination)?;
        if component == Component::Rtp && !far.direction.receives() {
            return Err(DropReason::Withheld);
        }
        Ok(to)
    }
}

/// The source of `kind` (0 to 4) for bob's port of `component`, against
/// what he states now: his stated address, its IP, its port, or a stranger.
fn source_of(kind: usize, far: FarAddress, component: Component) -> SocketAddr {
    let stated = model::stated_of(far, component)
        .unwrap_or_else(|| SocketAddr::new(far.rtp.ip(), far.rtp.port() + 1));
    match kind {
        0 => stated,
        1 => SocketAddr::new(stated.ip(), ANOTHER_PORT),
        2 => SocketAddr::new(ANOTHER_IP, stated.port()),
        3 => addr(STRANGERS[0]),
        _ => addr(STRANGERS[1]),
    }
}

/// A case: the relay, its ports, the events given so far and the clock.
struct Case {
    seed: u64,
    relay: Relay,
    a: PortPair,
    b: PortPair,
    events: Vec<Event>,
    now: Duration,
}

impl Case {
    fn new(seed: u64, bob: Bob) -> Self {
        let mut relay = relay(4);
        let a = relay.allocate(SESSION, Side::A, Duration::ZERO).unwrap();
        let b = relay.allocate(SESSION, Side::B, Duration::ZERO).unwrap();
        state(&mut relay, Side::A, FarAddress::new(addr(ALICE)), Duration::ZERO).unwrap();
        let mut case = Self { seed, relay, a, b, events: Vec::new(), now: Duration::ZERO };
        case.bob_states(bob);
        case
    }

    fn bob_states(&mut self, bob: Bob) {
        let far = bob.far();
        state(&mut self.relay, Side::B, far, self.now).unwrap();
        self.events.push(Event::Bob { far, at: self.now });
    }

    fn alice_states(&mut self, direction: Direction) {
        let far = FarAddress::new(addr(ALICE)).with_direction(direction);
        state(&mut self.relay, Side::A, far, self.now).unwrap();
        self.events.push(Event::Alice(direction));
    }

    /// A datagram from `src` to bob's port of `component`, then one of
    /// alice's of the same component, each checked against the model, and
    /// the source bob's side holds.
    fn datagram(&mut self, component: Component, src: SocketAddr) {
        let (len, alice) = match component {
            Component::Rtp => (RTP_LEN, addr(ALICE)),
            Component::Rtcp => (RTCP_LEN, addr(ALICE_RTCP)),
        };
        let expected = if !model::admits(&self.events, component, src, self.now) {
            Verdict::Drop(DropReason::StrictSource)
        } else if component == Component::Rtp && !model::alice(&self.events).receives() {
            Verdict::Drop(DropReason::Withheld)
        } else {
            Verdict::Forward { from: self.a.port(component), to: alice }
        };
        let verdict = self.relay.on_datagram(self.b.port(component), src, len, self.now);
        self.check(verdict, expected, &format!("{component:?} from {src}"));
        self.events.push(Event::Datagram { component, src, at: self.now });

        let expected = match model::alice_reaches(&self.events, component) {
            Ok(to) => Verdict::Forward { from: self.b.port(component), to },
            Err(reason) => Verdict::Drop(reason),
        };
        let verdict = self.relay.on_datagram(self.a.port(component), alice, len, self.now);
        self.check(verdict, expected, &format!("alice's {component:?} next"));

        let learned = self.relay.query(SESSION).unwrap().side(Side::B).unwrap().learned;
        let reported = match component {
            Component::Rtp => learned.rtp,
            Component::Rtcp => learned.rtcp,
        };
        let held = model::held(&self.events, component);
        self.check(reported, held, &format!("the {component:?} source held"));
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
    let mut bob = Bob {
        rtp: draw.below(BOB_RTP.len()),
        rtcp: draw.pick(&RTCP_CHOICES),
        direction: draw.pick(&DIRECTIONS),
        source: Source::Learned,
    };
    let mut case = Case::new(seed, bob);
    for _ in 0..STEPS {
        match draw.below(10) {
            0 => {
                match draw.below(5) {
                    0 => bob.rtp = (bob.rtp + 1) % BOB_RTP.len(),
                    1 => bob.rtcp = draw.other(&RTCP_CHOICES, bob.rtcp),
                    2 => bob.source = draw.other(&[Source::Stated, Source::Learned], bob.source),
                    3 => bob.direction = draw.other(&DIRECTIONS, bob.direction),
                    _ => {}
                }
                case.bob_states(bob);
            }
            1 => case.alice_states(draw.pick(&DIRECTIONS)),
            2..=6 => {
                let component = if draw.below(10) < 7 { Component::Rtp } else { Component::Rtcp };
                let src = source_of(draw.below(5), bob.far(), component);
                case.datagram(component, src);
            }
            _ => case.now += Duration::from_millis(draw.pick(&ADVANCES_MS)),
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
