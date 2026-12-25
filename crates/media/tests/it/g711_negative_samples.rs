//! The μ-law code of a negative sample is that of its one's complement, as
//! ITU-T G.191's reference coder takes it.

use media::codec::{g711_round_trip, mulaw_encode, G711Codec};

#[test]
fn the_smallest_negative_samples_encode_to_negative_zero() {
    assert_eq!(mulaw_encode(&[-1, -2, -3]), [0x7f, 0x7f, 0x7f]);
}

#[test]
fn a_negative_sample_is_quantized_by_its_ones_complement() {
    assert_eq!(g711_round_trip(&[-139], G711Codec::Pcmu), [-132]);
}
