//! What every codec of this crate holds to, whatever the octets.

use media_codec::{Codec, DecodeError, EncodeError, Kind, Params, Rate, G722, PCMA, PCMU};
use proptest::collection::vec;
use proptest::prelude::*;

const CODECS: [(&dyn Codec, Rate); 3] =
    [(&PCMA, Rate::Hz8000), (&PCMU, Rate::Hz8000), (&G722, Rate::Hz16000)];

const UNTOUCHED: i16 = 12_345;

proptest! {
    #[test]
    fn a_decoder_writes_the_samples_it_states_or_refuses(
        payloads in vec(vec(any::<u8>(), 0..300), 1..8),
        room in 0usize..700,
    ) {
        for (codec, rate) in CODECS {
            let mut decoder = codec.decoder(&Params::default(), rate).unwrap();
            for payload in &payloads {
                let mut out = vec![UNTOUCHED; room];
                let stated = decoder.inspect(payload);
                match (stated, decoder.decode(payload, &mut out)) {
                    (Ok(stated), Ok(written)) => {
                        prop_assert_eq!((stated.samples, stated.kind), (written, Kind::Speech));
                        prop_assert!(out[written..].iter().all(|s| *s == UNTOUCHED));
                    }
                    (Ok(stated), Err(refused)) => {
                        prop_assert_eq!(refused, DecodeError::NoRoom);
                        prop_assert!(stated.samples > room);
                    }
                    (Err(malformed), decoded) => {
                        prop_assert!(payload.is_empty());
                        prop_assert_eq!(decoded, Err(DecodeError::Malformed(malformed)));
                    }
                }
            }
        }
    }

    #[test]
    fn what_an_encoder_writes_decodes_to_as_many_samples(
        pcm in vec(any::<i16>(), 1..600),
        room in 0usize..700,
    ) {
        for (codec, rate) in CODECS {
            let mut encoder = codec.encoder(&Params::default(), rate).unwrap();
            let decoder = codec.decoder(&Params::default(), rate).unwrap();
            let mut out = vec![0; room];
            match encoder.encode(&pcm, &mut out) {
                Ok(written) => {
                    prop_assert_eq!(decoder.inspect(&out[..written]).unwrap().samples, pcm.len());
                }
                Err(EncodeError::PartialFrame) => {
                    prop_assert_ne!(pcm.len() % encoder.frame(), 0);
                }
                Err(EncodeError::NoRoom) => prop_assert!(room * encoder.frame() < pcm.len()),
            }
        }
    }
}
