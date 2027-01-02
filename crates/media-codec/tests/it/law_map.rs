//! The map between the laws against the conversion tables of ITU-T G.711.

use media_codec::{Law, LawMap};

/// ITU-T G.711 Table 3: the A-law value number, from 1, of each μ-law value
/// number, from 0.
#[rustfmt::skip]
const TO_A: [u8; 128] = [
    1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
    9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 27, 29, 31, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
    46, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96,
    97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112,
    113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128,
];

/// ITU-T G.711 Table 4: the μ-law value number, from 0, of each A-law value
/// number, from 1.
#[rustfmt::skip]
const TO_MU: [u8; 128] = [
    1, 3, 5, 7, 9, 11, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35,
    36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 48, 49, 49,
    50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 64,
    65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127,
];

/// The A-law code of the value number `n`, its even bits inverted.
fn a_law(n: u8) -> u8 {
    (0x80 | (n - 1)) ^ 0x55
}

/// The μ-law code of the value number `n`.
fn mu_law(n: u8) -> u8 {
    0xff - n
}

/// The value numbers, in order, whose code the map takes elsewhere than the
/// table does, `sign` the bit 0x80 of the codes or 0: each by one step.
fn one_step_off(
    map: &LawMap,
    pairs: impl Iterator<Item = (u8, u8, u8)>,
    code: fn(u8) -> u8,
    sign: u8,
) -> Vec<u8> {
    let off = pairs.filter(|(_, from, to)| map.of(from ^ sign) != code(*to) ^ sign);
    off.map(|(number, from, to)| {
        let beside = [to - 1, to + 1].map(|n| code(n) ^ sign);
        assert!(beside.contains(&map.of(from ^ sign)), "{number}: one step");
        number
    })
    .collect()
}

#[test]
fn the_map_leaves_the_recommendations_tables_by_one_step_at_most() {
    let to_a = LawMap::new(Law::Mu, Law::A);
    assert_eq!([0xff, 0x7f].map(|zero| to_a.of(zero)), [0xd5; 2], "either zero of the μ-law");
    let pairs = || (1..).zip(&TO_A[1..]).map(|(n, a)| (n, mu_law(n), *a));
    let positive: Vec<u8> = [48, 49, 64].into_iter().chain(80..=95).collect();
    assert_eq!(one_step_off(&to_a, pairs(), a_law, 0), positive);
    let negative: Vec<u8> = (2..=14).step_by(2).chain(positive).collect();
    assert_eq!(one_step_off(&to_a, pairs(), a_law, 0x80), negative);

    let to_mu = LawMap::new(Law::A, Law::Mu);
    let pairs = || (1..).zip(TO_MU).map(|(n, mu)| (n, a_law(n), mu));
    for sign in [0, 0x80] {
        let off = one_step_off(&to_mu, pairs(), mu_law, sign);
        assert_eq!(off, (80..=96).collect::<Vec<u8>>());
    }
}

#[test]
fn a_payload_is_mapped_octet_by_octet() {
    let mut payload = [0xff, 0x7e, 0x80, 0x00];
    LawMap::new(Law::Mu, Law::A).apply(&mut payload);
    assert_eq!(payload, [0xd5, 0x55, 0xaa, 0x2a], "the quietest and the loudest, each sign");
}
