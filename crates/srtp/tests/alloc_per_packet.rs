//! A packet of a source heard under the key allocates nothing, taken or
//! refused, and neither does a refused packet of a new one.

use std::num::NonZeroU16;

use alloc_counter::{events_on_this_thread, CountingAlloc};
use srtp::{MasterKey, Protector, Refusal, Suite, Unprotector};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn key(suite: Suite) -> MasterKey {
    MasterKey::new(suite, &[7; 32][..suite.key_len()], &[9; 14][..suite.salt_len()])
        .expect("the suite's lengths")
}

fn rtp(ssrc: u8, seq: u8) -> [u8; 200] {
    let mut buffer = [0xd5; 200];
    buffer[..12].copy_from_slice(&[0x80, 0, 0, seq, 0, 0, 0, 160, 0x55, 0x55, 0, ssrc]);
    buffer
}

/// Both ends of one packet each way, then its replay and a forgery of a new
/// source.
fn exchange(sender: &mut Protector, receiver: &mut Unprotector, seq: u8) {
    let mut buffer = rtp(1, seq);
    let len = sender.protect_rtp(&mut buffer, 172).expect("protected").len();
    let mut again = buffer;
    receiver.unprotect_rtp(&mut buffer[..len]).expect("taken");
    assert_eq!(receiver.unprotect_rtp(&mut again[..len]), Err(Refusal::Repeated));
    let mut forged = rtp(2, seq);
    let refused = receiver.unprotect_rtp(&mut forged[..len]);
    assert_eq!(refused, Err(Refusal::AuthenticationFailed));
    let mut buffer = rtp(1, seq);
    buffer[..8].copy_from_slice(&[0x80, 201, 0, 1, 0x55, 0x55, 0, 1]);
    let len = sender.protect_rtcp(&mut buffer, 64).expect("protected").len();
    receiver.unprotect_rtcp(&mut buffer[..len]).expect("taken");
}

#[test]
fn a_packet_of_a_known_source_allocates_nothing() {
    for suite in Suite::ALL {
        let two = NonZeroU16::new(2).expect("not 0");
        let mut sender = Protector::new(key(suite), two);
        let mut receiver = Unprotector::new(key(suite), two);
        exchange(&mut sender, &mut receiver, 1);
        let ((), events) = events_on_this_thread(|| {
            for seq in 2..100 {
                exchange(&mut sender, &mut receiver, seq);
            }
        });
        assert_eq!(events, 0, "{suite:?}");
    }
}
