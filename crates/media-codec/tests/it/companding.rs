//! G.711 against the values of ITU-T G.711's tables, and each code's
//! decoded sample encoding back to that code.

use media_codec::{alaw_decode, alaw_encode, mulaw_decode, mulaw_encode, Law};

use crate::sounds::{hash, hash_pcm};

#[test]
fn mulaw_decodes_and_encodes_the_tables_values() {
    let segment_tops = [0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0].map(mulaw_decode);
    assert_eq!(segment_tops, [32_124, 15_996, 7_932, 3_900, 1_884, 876, 372, 120]);
    let decoded = [0xff, 0x7f, 0x00, 0xef, 0x6f].map(mulaw_decode);
    assert_eq!(decoded, [0, 0, -32_124, 132, -132]);
    let encoded = [0, -1, 32_767, -32_768, 8_000, -8_000].map(mulaw_encode);
    assert_eq!(encoded, [0xff, 0x7f, 0x80, 0x00, 0xa0, 0x20], "8000 lies in 7932..8316");
}

#[test]
fn alaw_decodes_and_encodes_the_tables_values() {
    let decoded = [0xd5, 0x55, 0xaa, 0x2a, 0xd4, 0x54].map(alaw_decode);
    assert_eq!(decoded, [8, -8, 32_256, -32_256, 24, -24]);
    let encoded = [0, -1, 32_767, -32_768, 8_000, -8_000].map(alaw_encode);
    assert_eq!(encoded, [0xd5, 0x55, 0xaa, 0x2a, 0x8a, 0x0a], "8000 lies in 7936..8192");
    assert_eq!([0x8a, 0x0a].map(alaw_decode), [8_064, -8_064], "the interval's middle");
}

/// ITU-T G.191's coders take a negative sample's one's complement, so -5
/// meets the decision level that 4 meets, and -4 the one 3 meets.
#[test]
fn a_negative_sample_is_quantized_by_its_ones_complement() {
    assert_eq!([3, 4].map(mulaw_encode), [0xff, 0xfe]);
    assert_eq!([-4, -5].map(mulaw_encode), [0x7f, 0x7e]);
    assert_eq!([15, 16].map(alaw_encode), [0xd5, 0xd4]);
    assert_eq!([-16, -17].map(alaw_encode), [0x55, 0x54]);
}

#[test]
fn every_code_decodes_to_a_sample_that_encodes_back_to_it() {
    for code in 0..=u8::MAX {
        assert_eq!(alaw_encode(alaw_decode(code)), code, "A-law {code:#04x}");
        let back = if code == 0x7f { 0xff } else { code };
        assert_eq!(mulaw_encode(mulaw_decode(code)), back, "μ-law {code:#04x}, its -0 read as 0");
    }
}

#[test]
fn louder_samples_take_codes_of_larger_magnitude() {
    let magnitudes: Vec<i16> = (0..=32_767).step_by(97).collect();
    for pair in magnitudes.windows(2) {
        assert!(mulaw_decode(mulaw_encode(pair[0])) <= mulaw_decode(mulaw_encode(pair[1])));
        assert!(alaw_decode(alaw_encode(pair[0])) <= alaw_decode(alaw_encode(pair[1])));
    }
}

/// The hashes are those of what the ITU-T G.191 tool `g711demo` makes of
/// every 16-bit sample in rising order, and of its own codes.
#[test]
fn every_sample_is_coded_as_the_reference_tool_codes_it() {
    let heard = |law: Law| {
        let codes: Vec<u8> = (i16::MIN..=i16::MAX).map(|s| law.encode(s)).collect();
        let samples: Vec<i16> = codes.iter().map(|c| law.decode(*c)).collect();
        (hash(codes), hash_pcm(&samples))
    };
    assert_eq!(heard(Law::A), (0xf030_666e_b780_cf25, 0xe032_751e_d97c_f125));
    assert_eq!(heard(Law::Mu), (0x04ec_1f08_3fd7_8c2d, 0xef15_83b4_0170_0e25));
}
