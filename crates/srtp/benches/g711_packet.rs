//! One 20 ms G.711 packet, 12 bytes of header and 160 of payload, protected
//! and unprotected under each suite, each packet of a stream once: the
//! buffer's copy is timed with it.
//!
//! Run: `cargo bench -p srtp`

use std::hint::black_box;
use std::num::NonZeroU16;
use std::time::Duration;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use srtp::{MasterKey, Protector, Suite, Unprotector};

const PACKET_LEN: usize = 172;
const ROOM: usize = PACKET_LEN + 16;

fn key(suite: Suite) -> MasterKey {
    MasterKey::new(suite, &[7; 32][..suite.key_len()], &[9; 14][..suite.salt_len()])
        .expect("the suite's lengths")
}

/// The packet numbered `seq`, in a buffer with room for the tag.
fn packet(seq: u16) -> [u8; ROOM] {
    let mut buffer = [0xd5; ROOM];
    buffer[..12].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 160, 0x55, 0x55, 0, 1]);
    buffer[2..4].copy_from_slice(&seq.to_be_bytes());
    buffer
}

fn g711(c: &mut Criterion) {
    let one = NonZeroU16::MIN;
    for suite in Suite::ALL {
        let mut group = c.benchmark_group(suite.name());
        group.throughput(Throughput::Elements(1));
        let mut sender = Protector::new(key(suite), one);
        let mut seq = 0_u16;
        group.bench_function("protect", |b| {
            b.iter(|| {
                let mut buffer = packet(seq);
                seq = seq.wrapping_add(1);
                black_box(sender.protect_rtp(&mut buffer, PACKET_LEN).expect("protected").len())
            });
        });
        let mut sender = Protector::new(key(suite), one);
        let mut receiver = Unprotector::new(key(suite), one);
        let mut seq = 0_u16;
        group.bench_function("unprotect", |b| {
            b.iter_batched_ref(
                || {
                    let mut buffer = packet(seq);
                    seq = seq.wrapping_add(1);
                    let len = sender.protect_rtp(&mut buffer, PACKET_LEN).expect("sent").len();
                    (buffer, len)
                },
                |(buffer, len)| {
                    black_box(receiver.unprotect_rtp(&mut buffer[..*len]).expect("taken").len())
                },
                BatchSize::SmallInput,
            );
        });
        group.finish();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(4));
    targets = g711
}
criterion_main!(benches);
