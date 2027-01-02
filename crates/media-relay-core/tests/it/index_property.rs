//! No index leaves twice under one key, over drawn sessions.
//!
//! A case is one owner and one session of it, released and opened again under
//! the same id at times. Side A is secured, side B in the clear or secured. It
//! draws: runs of packets either way from three SSRCs that come and go, with
//! losses of up to 2,500 numbers, copies and late packets; a source that starts
//! its numbers again; two sources in turns under one SSRC; reports; either side
//! secured anew under new keys, its party keeping its key or not, moved or
//! not; the same statement again; a hold and a resume; and datagrams that wait,
//! decided, and leave after any of these.
//!
//! What is read is the wire alone. Each sealed packet XORed with what it holds
//! gives the keystream it was sealed with, the same for two packets of one key,
//! source and index and for no others: none may come twice in a whole run. Each
//! is opened too by its party, which holds the key stated to it and hears every
//! packet sent in its order, so an index the two ends read apart is found.
//! And none is lost: what a party sends leaves, sealed, but what a hold
//! withholds, what a renewal withdraws and the RTP [`Model`] lets go.
//! `INDEX_PROPERTY_SEED` replays one case, `INDEX_PROPERTY_CASES` sets how many
//! run.

use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroU16;
use std::time::Duration;

use media_relay_core::{
    Arrival, Component, Crossing, Direction, FarAddress, FarKeys, Forward, InterfaceId, Leaving,
    MediaSessions, OurKey, Place, PortPair, RelayConfig, SessionId, Side, SideSecurity, Unsealed,
};
use srtp::{Protector, Suite, Unprotector};

use crate::numbering_model::Model;
use crate::secured::{key, keystream, payload, rtcp, rtp, sealed_by};
use crate::support::{addr, FIRST_PORT, INACTIVITY, RELAY_IP};

const CASES: u64 = 60;
const STEPS: u32 = 120;
const ID: SessionId = SessionId(1);
const PLACES: NonZeroU16 = NonZeroU16::new(64).unwrap();
const PTIME: Duration = Duration::from_millis(20);
const ADDRESSES: [[&str; 2]; 2] =
    [["192.0.2.10:49170", "192.0.2.11:49180"], ["198.51.100.20:5004", "198.51.100.21:5006"]];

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

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn suite(&mut self) -> Suite {
        Suite::ALL[self.below(3) as usize]
    }
}

/// What a session, or a run, met.
#[derive(Debug, Clone, Copy, Default)]
struct Met {
    sessions: u64,
    sealed: u64,
    rollovers: u64,
    renewals: u64,
    restarts: u64,
    collisions: u64,
    withdrawn: u64,
    repeated: u64,
}

impl Met {
    fn add(&mut self, other: Self) {
        self.sessions += other.sessions;
        self.sealed += other.sealed;
        self.rollovers += other.rollovers;
        self.renewals += other.renewals;
        self.restarts += other.restarts;
        self.collisions += other.collisions;
        self.withdrawn += other.withdrawn;
        self.repeated += other.repeated;
    }

    fn all_at_once(&self) -> bool {
        let met = [self.rollovers, self.renewals, self.restarts, self.collisions, self.withdrawn];
        met.iter().all(|times| *times > 1)
    }
}

/// The far party of one side; `keys` on a secured one.
struct End {
    address: usize,
    held: bool,
    keys: Option<Keys>,
    /// The next number of each of its sources.
    sources: [u16; 3],
}

struct Keys {
    suite: Suite,
    tag: u32,
    own: u64,
    sends: Protector,
    opens: Unprotector,
    /// The highest number heard of each source under the relay's key.
    heard: BTreeMap<u32, u16>,
    /// What must be heard under it.
    model: Model,
}

struct Waiting {
    toward: usize,
    /// The secured epoch it was decided in, as the case counts them.
    epoch: u64,
    at: Duration,
    plain: Vec<u8>,
    leaving: Leaving,
}

struct Case<'r> {
    draw: Draw,
    media: MediaSessions,
    now: Duration,
    ends: [End; 2],
    epochs: [u64; 2],
    waiting: Vec<Waiting>,
    /// Whether what is decided waits for now.
    waits: bool,
    marks: u64,
    keys: u64,
    /// Every keystream of the run.
    streams: &'r mut HashSet<[u8; 16]>,
    session: Met,
    best: Met,
    whole: Met,
}

const SIDES: [Side; 2] = [Side::A, Side::B];

impl<'r> Case<'r> {
    fn new(seed: u64, streams: &'r mut HashSet<[u8; 16]>) -> Self {
        let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 4, INACTIVITY).unwrap();
        let mut draw = Draw(seed);
        let end = |draw: &mut Draw| End {
            address: 0,
            held: false,
            keys: None,
            sources: std::array::from_fn(|_| draw.next() as u16),
        };
        let ends = [end(&mut draw), end(&mut draw)];
        let mut case = Self {
            draw,
            media: MediaSessions::new(config),
            now: Duration::ZERO,
            ends,
            epochs: [0; 2],
            waiting: Vec::new(),
            waits: false,
            marks: seed << 32,
            keys: seed << 32,
            streams,
            session: Met::default(),
            best: Met::default(),
            whole: Met::default(),
        };
        case.open();
        case
    }

    fn open(&mut self) {
        for (n, side) in (0..).zip(SIDES) {
            let rtp = FIRST_PORT + 2 * n;
            let ports = PortPair { rtp, rtcp: rtp + 1 };
            self.media.open_side(ID, side, ports.on(InterfaceId::FIRST), self.now);
        }
        self.session = Met { sessions: 1, ..Met::default() };
        for end in &mut self.ends {
            end.keys = None;
        }
        self.secure(0);
        if self.draw.one_in(2) {
            self.secure(1);
        } else {
            self.state(1);
        }
    }

    fn close(&mut self) {
        self.media.close(ID);
        self.whole.add(self.session);
        if self.session.all_at_once() || !self.best.all_at_once() {
            self.best = self.session;
        }
    }

    fn fresh_key(&mut self) -> u64 {
        self.keys += 1;
        self.keys
    }

    /// `side` under new keys of ours, its party keeping its own at times.
    fn secure(&mut self, side: usize) {
        let suite = self.draw.suite();
        let (ours, tag) = (self.fresh_key(), self.keys as u32);
        let key = OurKey { tag, key: key(suite, ours) };
        self.media.secure(ID, SIDES[side], SideSecurity::Secured(vec![key])).unwrap();
        self.epochs[side] += 1;
        let kept = self.ends[side].keys.take();
        let kept = kept.filter(|keys| keys.suite == suite && self.draw.one_in(2));
        let (own, sends) = match kept {
            Some(Keys { own, sends, .. }) => (own, sends),
            None => {
                let own = self.fresh_key();
                (own, Protector::new(crate::secured::key(suite, own), PLACES))
            }
        };
        let opens = Unprotector::new(crate::secured::key(suite, ours), PLACES);
        let (heard, model) = (BTreeMap::new(), Model::default());
        self.ends[side].keys = Some(Keys { suite, tag, own, sends, opens, heard, model });
        self.state(side);
    }

    fn state(&mut self, side: usize) {
        let End { address, held, keys, .. } = &self.ends[side];
        let direction = if *held { Direction::SendOnly } else { Direction::SendRecv };
        let far = FarAddress::new(addr(ADDRESSES[side][*address])).with_direction(direction);
        match keys {
            None => self.media.expect_far(ID, SIDES[side], far, self.now),
            Some(Keys { suite, tag, own, .. }) => {
                let party = key(*suite, *own);
                let keys = FarKeys { ours: *tag, party: &party };
                self.media.expect_secured_far(ID, SIDES[side], far, keys, self.now)
            }
        }
        .unwrap();
    }

    fn step(&mut self) {
        self.waits = self.draw.one_in(3);
        match self.draw.below(16) {
            0..=6 => self.run(false),
            7 | 8 => self.run(true),
            9 => self.collide(),
            10 => self.report(),
            11 => {
                let side = self.draw.below(2) as usize;
                if self.ends[side].keys.is_some() && self.draw.one_in(2) {
                    self.ends[side].address ^= 1;
                    self.secure(side);
                    self.session.renewals += 1;
                }
            }
            12 => {
                let side = self.draw.below(2) as usize;
                self.ends[side].held ^= self.draw.one_in(2);
                self.state(side);
            }
            13 => {
                let side = self.draw.below(2) as usize;
                self.state(side);
            }
            14 => self.leave(),
            _ if self.draw.one_in(8) => {
                self.close();
                self.open();
            }
            _ => self.now += Duration::from_millis(500),
        }
    }

    /// A run of one source of one side, which starts its numbers again first
    /// when `again`; a secured party does so under a new SSRC only, since its
    /// own context refuses it.
    fn run(&mut self, again: bool) {
        let side = self.draw.below(2) as usize;
        let source = self.draw.below(3) as usize;
        let clear = self.ends[side].keys.is_none();
        if again && clear {
            self.now += Duration::from_millis(200);
            self.ends[side].sources[source] = self.draw.next() as u16;
            self.session.restarts += u64::from(self.ends[side ^ 1].keys.is_some());
        }
        let stride = [1, 1, 40, 2_500][self.draw.below(4) as usize];
        let packets = 12 + self.draw.below(40);
        let mut late = None;
        for _ in 0..packets {
            let lost = self.draw.below(stride) as u16;
            let next = self.ends[side].sources[source].wrapping_add(1 + lost);
            self.ends[side].sources[source] = next;
            self.now += PTIME;
            if late.is_none() && self.draw.one_in(12) {
                late = Some(next);
                continue;
            }
            self.said(side, source, next);
            if clear && self.draw.one_in(12) {
                self.said(side, source, next);
            }
            if let Some(seq) = late.take_if(|_| clear || stride == 1) {
                self.said(side, source, seq);
            }
        }
    }

    /// Two sources in turns under one SSRC, toward a secured side.
    fn collide(&mut self) {
        if self.ends[1].keys.is_some() {
            return;
        }
        let (turn, source) = (1 + self.draw.below(3), self.draw.below(3) as usize);
        let mut other = self.ends[1].sources[source].wrapping_add(20_000);
        for _ in 0..20 {
            for _ in 0..turn {
                self.now += PTIME / 2;
                let next = self.ends[1].sources[source].wrapping_add(1);
                self.ends[1].sources[source] = next;
                self.said(1, source, next);
            }
            for _ in 0..turn {
                self.now += PTIME / 2;
                other = other.wrapping_add(1);
                self.said(1, source, other);
            }
        }
        self.session.collisions += 1;
    }

    fn mark(&mut self) -> u64 {
        self.marks += 1;
        self.marks
    }

    fn said(&mut self, side: usize, source: usize, seq: u16) {
        let ssrc = 0x1000 * (side as u32 + 1) + source as u32;
        let plain = rtp(ssrc, seq, self.mark());
        self.sent(side, plain);
    }

    fn report(&mut self) {
        for side in [0, 1] {
            let plain = rtcp(0x1000 * (side as u32 + 1), self.mark());
            self.sent(side, plain);
        }
    }

    /// `plain` sent by `side`'s party: decided, and sent on at once or later.
    fn sent(&mut self, side: usize, plain: Vec<u8>) {
        let wire = match &mut self.ends[side].keys {
            Some(keys) => sealed_by(&mut keys.sends, &plain),
            None => plain.clone(),
        };
        let src = addr(ADDRESSES[side][self.ends[side].address]);
        let place = Place { session: ID, side: SIDES[side], component: Component::Rtp };
        let (toward, mut room) = (side ^ 1, Vec::new());
        let (epoch, at) = (self.epochs[toward], self.now);
        if !self.waits {
            self.leave();
            return match self.media.cross(place, src, &wire, &mut room, self.now) {
                Crossing::Send { carried, .. } => {
                    let sent = carried.bytes(&wire, &room).to_vec();
                    self.left((toward, epoch, at), &plain, Ok(sent));
                }
                Crossing::Unsealed(why) => self.left((toward, epoch, at), &plain, Err(why)),
                Crossing::Drop(_) => self.withheld(toward),
            };
        }
        let arrival = self.media.arrive(place, src, &wire, &mut room, self.now);
        let Arrival::Forward(Forward { carried, leaving, .. }) = arrival else {
            return self.withheld(toward);
        };
        assert_eq!(carried.bytes(&wire, &room), plain, "opened as it was sent");
        self.waiting.push(Waiting { toward, epoch, at, plain, leaving });
        if self.waiting.len() >= 128 {
            self.leave();
        }
    }

    fn withheld(&self, toward: usize) {
        assert!(self.ends[toward].held, "only a hold withholds what an honest party sends");
    }

    /// What waits leaves, in its order.
    fn leave(&mut self) {
        for Waiting { toward, epoch, at, plain, leaving } in std::mem::take(&mut self.waiting) {
            let mut room = Vec::new();
            let sealed = self.media.seal(leaving, &plain, &mut room);
            let sent = sealed.map(|carried| carried.bytes(&plain, &room).to_vec());
            self.left((toward, epoch, at), &plain, sent);
        }
    }

    /// `plain`, arrived at `at` and decided toward `toward` in its `epoch`, left as
    /// `sent`.
    fn left(
        &mut self,
        (toward, epoch, at): (usize, u64, Duration),
        plain: &[u8],
        sent: Result<Vec<u8>, Unsealed>,
    ) {
        let Some(keys) = self.ends[toward].keys.as_mut() else { return };
        let is_rtp = plain[1] == 0;
        if epoch == self.epochs[toward] {
            let must_leave = !is_rtp || keys.model.must_leave(plain, at);
            assert!(sent.is_ok() || !must_leave, "lost for no cause: {:?}", sent.err());
        }
        let mut buffer = match sent {
            Ok(sent) => {
                assert_eq!(epoch, self.epochs[toward], "sealed past a renewal");
                sent
            }
            Err(Unsealed::Withdrawn) => {
                assert_ne!(epoch, self.epochs[toward], "withdrawn with no renewal");
                self.session.withdrawn += 1;
                return;
            }
            Err(Unsealed::Repeated) => {
                self.session.repeated += 1;
                return;
            }
            Err(Unsealed::Unconfirmed) => return,
            Err(why) => panic!("not sealed: {why:?}"),
        };
        self.session.sealed += 1;
        let clear = if is_rtp { 12 } else { 8 };
        let stream = keystream(plain, &buffer, clear);
        assert!(self.streams.insert(stream), "an index was sealed twice under one key");

        let opened = if is_rtp {
            keys.opens.unprotect_rtp(&mut buffer)
        } else {
            keys.opens.unprotect_rtcp(&mut buffer)
        };
        let opened = opened.unwrap_or_else(|why| panic!("its party refuses it: {why}"));
        assert_eq!(opened[clear..], plain[clear..], "its party hears what was sent");
        if is_rtp {
            let seq = u16::from_be_bytes([opened[2], opened[3]]);
            let ssrc = u32::from_be_bytes(opened[8..12].try_into().unwrap());
            let highest = keys.heard.entry(ssrc).or_insert(seq);
            if seq.wrapping_sub(*highest) < 1 << 15 {
                self.session.rollovers += u64::from(seq < *highest);
                *highest = seq;
            }
        }
    }
}

#[test]
fn no_index_leaves_twice_under_one_key() {
    assert_ne!(payload(1)[..16], payload(2)[..16], "the packets differ");
    let var = |name: &str| std::env::var(name).ok().and_then(|value| value.parse::<u64>().ok());
    let seeds = match var("INDEX_PROPERTY_SEED") {
        Some(seed) => seed..seed + 1,
        None => 1..1 + var("INDEX_PROPERTY_CASES").unwrap_or(CASES),
    };
    let mut streams = HashSet::new();
    let (mut whole, mut whole_sessions, mut best) = (Met::default(), 0, Met::default());
    for seed in seeds {
        println!("INDEX_PROPERTY_SEED={seed}");
        let mut case = Case::new(seed, &mut streams);
        for _ in 0..STEPS {
            case.step();
        }
        case.leave();
        case.close();
        whole.add(case.whole);
        if case.best.all_at_once() {
            whole_sessions += 1;
            best = case.best;
        }
    }
    println!("met over the run: {whole:?}");
    println!("cases with a session that met them all: {whole_sessions}, one of them: {best:?}");
    assert!(best.all_at_once(), "no session met them all: {whole:?}");
    assert!(whole.repeated > 0, "{whole:?}");
}
