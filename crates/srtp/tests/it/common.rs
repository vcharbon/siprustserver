//! What the tests share: keys, packets and the calls that own their buffer.

use std::num::NonZeroU16;

use srtp::{MasterKey, Protector, Refusal, Suite, Unprotector};

/// The bytes `text` states in hexadecimal.
pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> =
        text.chars().map(|c| c.to_digit(16).expect("a hexadecimal digit") as u8).collect();
    digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
}

pub fn sources(max: u16) -> NonZeroU16 {
    NonZeroU16::new(max).expect("not 0")
}

pub fn one_source() -> NonZeroU16 {
    sources(1)
}

/// A key of `suite`, its bytes counting from `first`.
pub fn key(suite: Suite, first: u8) -> MasterKey {
    let bytes: Vec<u8> = (first..).take(suite.key_len() + suite.salt_len()).collect();
    let (key, salt) = bytes.split_at(suite.key_len());
    MasterKey::new(suite, key, salt).expect("the suite's lengths")
}

/// The two ends of one direction under one key.
pub fn ends(suite: Suite, max: u16) -> (Protector, Unprotector) {
    let sender = Protector::new(key(suite, 1), sources(max));
    (sender, Unprotector::new(key(suite, 1), sources(max)))
}

/// `packet` protected, in a buffer of its own.
pub fn protected_rtp(sender: &mut Protector, packet: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut buffer = packet.to_vec();
    buffer.resize(packet.len() + sender.suite().rtp_overhead(), 0);
    sender.protect_rtp(&mut buffer, packet.len()).map(<[u8]>::to_vec)
}

/// `packet` protected, in a buffer of its own.
pub fn protected_rtcp(sender: &mut Protector, packet: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut buffer = packet.to_vec();
    buffer.resize(packet.len() + sender.suite().rtcp_overhead(), 0);
    sender.protect_rtcp(&mut buffer, packet.len()).map(<[u8]>::to_vec)
}
