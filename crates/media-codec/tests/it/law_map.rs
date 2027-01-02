//! The map between the laws against the code each decoded value encodes to:
//! where the conversion tables of ITU-T G.711 §3.5 say otherwise, and how.

use media_codec::{Law, LawMap};

/// The value number of `code`, from 0 the quietest (ITU-T G.711 Tables 1
/// and 2).
fn number(law: Law, code: u8) -> i16 {
    i16::from(match law {
        Law::A => (code ^ 0x55) & 0x7f,
        Law::Mu => !code & 0x7f,
    })
}

/// The value numbers of `from`, of the sign `sign`, that the map takes
/// elsewhere than decoding and encoding do, and by how many steps.
fn apart(from: Law, to: Law, sign: u8) -> Vec<(i16, i16)> {
    let map = LawMap::new(from, to);
    let mut off: Vec<(i16, i16)> = (0..0x80)
        .map(|low| low | sign)
        .map(|code| {
            let (mapped, encoded) = (map.of(code), to.encode(from.decode(code)));
            assert_eq!(mapped & 0x80, sign, "{code:#04x} keeps its sign");
            (number(from, code), number(to, mapped) - number(to, encoded))
        })
        .filter(|(_, steps)| *steps != 0)
        .collect();
    off.sort_unstable();
    off
}

/// `numbers`, each `steps` apart.
fn each(numbers: impl IntoIterator<Item = i16>, steps: i16) -> Vec<(i16, i16)> {
    numbers.into_iter().map(|number| (number, steps)).collect()
}

/// The negative ones add the codes whose sample is on a decision value of the
/// A-law.
#[test]
fn a_mu_law_code_maps_as_it_encodes_or_one_step_louder() {
    let louder = [48, 49, 64].into_iter().chain(80..=95);
    assert_eq!(apart(Law::Mu, Law::A, 0x80), each(louder.clone(), 1));
    let on_a_decision = (2..=14).step_by(2);
    assert_eq!(apart(Law::Mu, Law::A, 0), each(on_a_decision.chain(louder), 1));
}

#[test]
fn an_a_law_code_maps_as_it_encodes_or_one_step_quieter() {
    for sign in [0x80, 0] {
        assert_eq!(apart(Law::A, Law::Mu, sign), each(79..=95, -1));
    }
}

/// The quietest of each sign and the loudest of each, by Table 3.
#[test]
fn a_payload_is_mapped_octet_by_octet() {
    let mut payload = [0xff, 0x7f, 0x80, 0x00];
    LawMap::new(Law::Mu, Law::A).apply(&mut payload);
    assert_eq!(payload, [0xd5, 0x55, 0xaa, 0x2a]);
}

#[test]
fn a_law_maps_to_itself_unchanged() {
    for law in [Law::A, Law::Mu] {
        let map = LawMap::new(law, law);
        assert!((0..=u8::MAX).all(|code| map.of(code) == code), "{law:?}");
    }
}
