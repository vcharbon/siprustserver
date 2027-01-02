//! G.722 against the ITU-T G.191 reference coder.
//!
//! Each hash is that of the octets the tool's encoder made of a sound of
//! [`crate::sounds`], or of the samples its decoder made of octets, in
//! mode 1. Equality is to the bit.

use media_codec::{Codec, Params, Rate, G722};

use crate::sounds::{
    full_scale, hash, hash_pcm, hostile_octets, noise, random_octets, speech_like, sweep, SAMPLES,
};

const PACKET: usize = 320;

fn encoded(pcm: &[i16]) -> Vec<u8> {
    let mut encoder = G722.encoder(&Params::default(), Rate::Hz16000).unwrap();
    let mut octets = vec![0; pcm.len() / 2];
    for (packet, out) in pcm.chunks(PACKET).zip(octets.chunks_mut(PACKET / 2)) {
        assert_eq!(encoder.encode(packet, out), Ok(out.len()));
    }
    octets
}

fn decoded(octets: &[u8]) -> Vec<i16> {
    let mut decoder = G722.decoder(&Params::default(), Rate::Hz16000).unwrap();
    let mut pcm = vec![0; octets.len() * 2];
    for (payload, out) in octets.chunks(PACKET / 2).zip(pcm.chunks_mut(PACKET)) {
        assert_eq!(decoder.decode(payload, out), Ok(out.len()));
    }
    pcm
}

#[test]
fn every_sound_is_coded_and_decoded_as_the_reference_does() {
    for (name, pcm, octets_hash, sound_hash) in [
        ("speech-like", speech_like(), 0x6d39_89e5_6bee_447a, 0x70da_0007_422d_5571),
        ("a sweep", sweep(12_000), 0xe120_19f4_d43d_23df, 0x7530_1cd7_4dda_d7e6),
        ("a full-scale sweep", sweep(32_767), 0x4a8a_74ee_6573_88fd, 0x8614_d18f_6c91_c6da),
        ("the two ends of the range", full_scale(), 0x8d2a_4b69_b179_681d, 0xf61a_ab34_fd27_2e56),
        ("loud noise", noise(32_767), 0x5904_e2bb_75c5_2ea8, 0xd9c9_ba60_68b1_c160),
        ("faint noise", noise(20), 0x78e9_5357_8d40_089f, 0x578c_752f_250a_9ae7),
    ] {
        assert_eq!(pcm.len(), SAMPLES as usize);
        let octets = encoded(&pcm);
        assert_eq!(hash(octets.iter().copied()), octets_hash, "{name}: the octets");
        assert_eq!(hash_pcm(&decoded(&octets)), sound_hash, "{name}: the sound");
    }
}

#[test]
fn octets_no_encoder_made_are_decoded_as_the_reference_does() {
    assert_eq!(hash_pcm(&decoded(&random_octets())), 0x10ad_9623_c70b_962b);
    assert_eq!(hash_pcm(&decoded(&hostile_octets())), 0xc12a_124b_3407_6b21);
}

#[test]
fn a_coder_reset_is_a_new_one() {
    let pcm = speech_like();
    let (pcm, octets) = (&pcm[..PACKET * 5], &encoded(&pcm)[..PACKET]);
    let mut encoder = G722.encoder(&Params::default(), Rate::Hz16000).unwrap();
    let mut decoder = G722.decoder(&Params::default(), Rate::Hz16000).unwrap();
    let mut pass = || {
        let (mut payload, mut out) = (vec![0; pcm.len() / 2], vec![0; octets.len() * 2]);
        encoder.encode(pcm, &mut payload).unwrap();
        decoder.decode(octets, &mut out).unwrap();
        encoder.reset();
        decoder.reset();
        (payload, out)
    };
    assert_eq!(pass(), pass());
}
