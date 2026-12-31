//! One case of the lane: a peer's packets through both contexts, over the keys
//! of its session, and a peer's key parameters through the reader.

use std::collections::BTreeMap;
use std::num::NonZeroU16;

use srtp::sdes::{self, SdesError};
use srtp::{
    Lifetime, MasterKey, Mki, OtherKey, Protector, Refusal, RekeyError, Suite, Unprotector,
    MAX_KEYS,
};

/// The most a suite and an MKI add to a packet.
const ROOM: usize = 20 + Mki::MAX_LEN;

/// The octets of the MKI of a session's key.
const MKI_LENS: [usize; 4] = [0, 4, 1, Mki::MAX_LEN];

/// The step that opens a new key, and the one that states the key again. Any
/// other is a packet.
pub const NEW_KEY: u8 = 1;
pub const STATED_AGAIN: u8 = 2;

/// The furthest one number of a source is from the last once a key was changed:
/// the receiver then goes on from the packets of the key alone, up to a replay
/// window behind the sender, and may place a longer jump elsewhere.
const LONGEST_JUMP: u16 = 1 << 14;

/// What the contexts made of the steps of one input.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The RTP packets protected, then taken as they were.
    pub rtp: usize,
    /// The RTCP packets protected, then taken as they were.
    pub rtcp: usize,
    /// The new keys taken.
    pub keys: usize,
    /// The keys taken as stated again.
    pub stated: usize,
}

/// Both ends of a session, the keys it ran under and what they made.
struct Session {
    suite: Suite,
    sender: Protector,
    receiver: Unprotector,
    /// The keys the session ran under, by the byte that makes each.
    keys: Vec<u8>,
    /// The last number protected of each source, by its SSRC.
    last: BTreeMap<[u8; 4], u16>,
    seen: Seen,
}

/// The key of `suite` made of `byte`, stated with the MKI and the lifetime
/// `pick` gives: a length of [`MKI_LENS`], and none or a few packets.
fn key(suite: Suite, byte: u8, pick: u8) -> MasterKey {
    let (key, salt) = (&[byte; 32][..suite.key_len()], &[9; 14][..suite.salt_len()]);
    let mut key = MasterKey::new(suite, key, salt).expect("the suite's lengths");
    let (mki, packets) = (usize::from(pick) % MKI_LENS.len(), usize::from(pick) / MKI_LENS.len());
    if let Some(mki) = Mki::new(&vec![5; MKI_LENS[mki]]) {
        key = key.with_mki(mki);
    }
    match Lifetime::new(packets as u64) {
        Some(lifetime) => key.with_lifetime(lifetime),
        None => key,
    }
}

impl Session {
    fn open(suite: Suite, pick: u8) -> Self {
        let few = NonZeroU16::new(4).expect("not 0");
        Self {
            suite,
            sender: Protector::new(key(suite, 7, pick), few),
            receiver: Unprotector::new(key(suite, 7, pick), few),
            keys: vec![7],
            last: BTreeMap::new(),
            seen: Seen::default(),
        }
    }

    /// Both ends take the key of `byte`, or refuse it by one name: one the
    /// session ran under, or one too many.
    fn new_key(&mut self, byte: u8, pick: u8) {
        let made = || key(self.suite, byte, pick);
        let (sender, receiver) = (self.sender.rekeyed(made()), self.receiver.rekeyed(made()));
        let refusal = if self.keys.contains(&byte) {
            Some(RekeyError::SameKey)
        } else {
            (self.keys.len() >= MAX_KEYS).then_some(RekeyError::TooManyKeys)
        };
        assert_eq!(
            (sender.as_ref().err(), receiver.as_ref().err()),
            (refusal.as_ref(), refusal.as_ref())
        );
        if let (Ok(sender), Ok(receiver)) = (sender, receiver) {
            (self.sender, self.receiver) = (sender, receiver);
            self.keys.push(byte);
            self.seen.keys += 1;
        }
    }

    /// Both ends take the key of `byte` as stated again when it is the one they
    /// hold, and refuse it when it is not.
    fn stated_again(&mut self, byte: u8, pick: u8) {
        let expected = if self.keys.last() == Some(&byte) { Ok(()) } else { Err(OtherKey) };
        assert_eq!(self.sender.restated(key(self.suite, byte, pick)), expected);
        assert_eq!(self.receiver.restated(key(self.suite, byte, pick)), expected);
        self.seen.stated += usize::from(expected.is_ok());
    }

    /// The packet goes to the receiver as it is, which refuses it, no key having
    /// made it, and leaves it; then through the sender. What the sender takes,
    /// the receiver gives back, once.
    fn packet(&mut self, packet: &[u8]) {
        let mut raw = packet.to_vec();
        assert!(self.receiver.unprotect_rtp(&mut raw).is_err(), "a packet no key made");
        assert!(self.receiver.unprotect_rtcp(&mut raw).is_err(), "a packet no key made");
        assert_eq!(raw, packet, "a refused packet is left as it was");
        if !self.jumps(packet) {
            self.rtp(packet);
        }
        self.rtcp(packet);
        assert_eq!(self.sender.packets_left(), self.receiver.packets_left());
    }

    /// Whether the RTP packet is over [`LONGEST_JUMP`] from the last of its
    /// source, once a key was changed.
    fn jumps(&self, packet: &[u8]) -> bool {
        let last = numbered(packet).and_then(|(ssrc, seq)| Some((self.last.get(&ssrc)?, seq)));
        let apart = |last: u16, seq: u16| last.wrapping_sub(seq).min(seq.wrapping_sub(last));
        self.keys.len() > 1 && last.is_some_and(|(last, seq)| apart(*last, seq) > LONGEST_JUMP)
    }

    fn rtp(&mut self, packet: &[u8]) {
        let mut buffer = [packet, &[0; ROOM]].concat();
        if let Ok(made) = self.sender.protect_rtp(&mut buffer, packet.len()).map(<[u8]>::len) {
            let mut again = buffer[..made].to_vec();
            assert_eq!(self.receiver.unprotect_rtp(&mut buffer[..made]), Ok(packet));
            let replayed = self.receiver.unprotect_rtp(&mut again).map(<[u8]>::len);
            assert!(matches!(replayed, Err(Refusal::Repeated | Refusal::KeyExhausted)));
            self.last.extend(numbered(packet));
            self.seen.rtp += 1;
        }
    }

    fn rtcp(&mut self, packet: &[u8]) {
        let mut buffer = [packet, &[0; ROOM]].concat();
        if let Ok(made) = self.sender.protect_rtcp(&mut buffer, packet.len()).map(<[u8]>::len) {
            let mut again = buffer[..made].to_vec();
            assert_eq!(self.receiver.unprotect_rtcp(&mut buffer[..made]), Ok(packet));
            let replayed = self.receiver.unprotect_rtcp(&mut again).map(<[u8]>::len);
            assert!(matches!(replayed, Err(Refusal::Repeated | Refusal::KeyExhausted)));
            self.seen.rtcp += 1;
        }
    }
}

/// The SSRC and the number of an RTP packet.
fn numbered(packet: &[u8]) -> Option<([u8; 4], u16)> {
    let [_, _, s0, s1, _, _, _, _, ssrc @ ..] = packet.first_chunk::<12>()?;
    Some((*ssrc, u16::from_be_bytes([*s0, *s1])))
}

/// `input` as one session: a byte that picks the suite, one that states its
/// first key, then its steps, each behind the byte that names it. [`NEW_KEY`] and
/// [`STATED_AGAIN`] take two bytes, the key and what is stated with it; a packet
/// is behind its length in two bytes, the last one cut short.
pub fn packets(input: &[u8]) -> Seen {
    let Some((&[suite, pick], mut rest)) = input.split_first_chunk() else {
        return Seen::default();
    };
    let mut session = Session::open(Suite::ALL[usize::from(suite) % Suite::ALL.len()], pick);
    while let Some((&[step, a, b], tail)) = rest.split_first_chunk() {
        rest = tail;
        match step {
            NEW_KEY => session.new_key(a, b),
            STATED_AGAIN => session.stated_again(a, b),
            _ => {
                let len = usize::from(u16::from_be_bytes([a, b])).min(tail.len());
                let (packet, tail) = tail.split_at(len);
                rest = tail;
                session.packet(packet);
            }
        }
    }
    session.seen
}

/// `input` as the key parameters of each suite, in the order of
/// [`Suite::ALL`]: the lifetime of a key that reads, or the refusal. A key
/// that reads is written as text that reads to the same text again.
pub fn key_params(input: &[u8]) -> Vec<Result<Option<u64>, SdesError>> {
    let text = String::from_utf8_lossy(input);
    let read = |suite| {
        let read = sdes::read(suite, &text)?;
        let written = sdes::write(&read.key);
        let again = sdes::read(suite, written.as_str()).expect("what was written reads");
        assert_eq!(sdes::write(&again.key).as_str(), written.as_str());
        Ok(read.key.lifetime().map(|lifetime| lifetime.packets()))
    };
    Suite::ALL.into_iter().map(read).collect()
}
