//! One case of the lane: a peer's packets through both contexts, and a
//! peer's key parameters through the reader.

use std::num::NonZeroU16;

use srtp::sdes::{self, SdesError};
use srtp::{MasterKey, Mki, Protector, Refusal, Suite, Unprotector};

/// The most a suite and an MKI add to a packet.
const ROOM: usize = 20 + Mki::MAX_LEN;

/// The octets of the MKI of a session's key.
const MKI_LENS: [usize; 4] = [0, 4, 1, Mki::MAX_LEN];

/// What the contexts made of the packets of one input.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The RTP packets protected, then taken as they were.
    pub rtp: usize,
    /// The RTCP packets protected, then taken as they were.
    pub rtcp: usize,
}

/// `input` as the packets of one session: a byte that picks the suite
/// and the length of the MKI, then each packet behind its length in two bytes, the last one cut short.
///
/// Each goes to the receiver as it is, which refuses it, no key having made
/// it, and leaves it; then through the sender. What the sender takes, the
/// receiver gives back, once.
pub fn packets(input: &[u8]) -> Seen {
    let mut seen = Seen::default();
    let Some((pick, mut rest)) = input.split_first() else { return seen };
    let pick = usize::from(*pick);
    let suite = Suite::ALL[pick % Suite::ALL.len()];
    let mki = Mki::new(&vec![5; MKI_LENS[pick / Suite::ALL.len() % MKI_LENS.len()]]);
    let key = || {
        let (key, salt) = (&[7; 32][..suite.key_len()], &[9; 14][..suite.salt_len()]);
        let key = MasterKey::new(suite, key, salt).expect("the suite's lengths");
        match &mki {
            Some(mki) => key.with_mki(mki.clone()),
            None => key,
        }
    };
    let few = NonZeroU16::new(4).expect("not 0");
    let (mut sender, mut receiver) = (Protector::new(key(), few), Unprotector::new(key(), few));
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len)).min(tail.len());
        let (packet, tail) = tail.split_at(len);
        rest = tail;

        let mut raw = packet.to_vec();
        assert!(receiver.unprotect_rtp(&mut raw).is_err(), "a packet no key made");
        assert!(receiver.unprotect_rtcp(&mut raw).is_err(), "a packet no key made");
        assert_eq!(raw, packet, "a refused packet is left as it was");

        let mut buffer = [packet, &[0; ROOM]].concat();
        if let Ok(made) = sender.protect_rtp(&mut buffer, len).map(<[u8]>::len) {
            let mut again = buffer[..made].to_vec();
            assert_eq!(receiver.unprotect_rtp(&mut buffer[..made]), Ok(packet));
            assert_eq!(receiver.unprotect_rtp(&mut again), Err(Refusal::Repeated));
            seen.rtp += 1;
        }
        let mut buffer = [packet, &[0; ROOM]].concat();
        if let Ok(made) = sender.protect_rtcp(&mut buffer, len).map(<[u8]>::len) {
            let mut again = buffer[..made].to_vec();
            assert_eq!(receiver.unprotect_rtcp(&mut buffer[..made]), Ok(packet));
            assert_eq!(receiver.unprotect_rtcp(&mut again), Err(Refusal::Repeated));
            seen.rtcp += 1;
        }
    }
    seen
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
