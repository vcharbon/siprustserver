//! Holes that open before the sound is all back from the one before, as
//! packets shorter than the return leave them.

use media_codec::Params;

use crate::concealment::{voice, CODECS};

#[test]
fn holes_between_short_packets_fall_to_silence_as_one() {
    for (codec, rate, per_ms) in CODECS {
        let pcm = voice(140.0, per_ms, 200, |_| 8_000.0);
        let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
        let mut decoder = codec.decoder(&Params::default(), rate).unwrap();
        let (mut payload, mut out) = (vec![0; pcm.len()], vec![0; pcm.len()]);
        let octets = encoder.encode(&pcm, &mut payload).unwrap();
        decoder.decode(&payload[..octets], &mut out).unwrap();

        let mut concealed = 0;
        for round in 0..100 {
            let hole = decoder.lost(10 * per_ms, None, &mut out);
            concealed += hole;
            assert!(concealed <= 60 * per_ms, "{}, hole {round}: {concealed}", codec.name());
            let heard = decoder.decode(&payload[round..=round], &mut out[hole..]).unwrap();
            let peak = out[..hole + heard].iter().map(|s| s.unsigned_abs()).max().unwrap();
            assert!(round < 6 || peak < 600, "{}, hole {round}: {peak}", codec.name());
        }

        decoder.decode(&payload[..octets / 10], &mut out).unwrap();
        assert_eq!(decoder.lost(60 * per_ms, None, &mut out), 60 * per_ms, "a hole of its own");
    }
}
