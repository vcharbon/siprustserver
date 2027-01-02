//! A coder allocates nothing once it is made, a hole and a reset included.

use alloc_counter::{events_on_this_thread, CountingAlloc};
use media_codec::testkit::TestCodec;
use media_codec::{Codec, Params, Rate, G722, PCMA, PCMU};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const CODECS: [(&dyn Codec, Rate); 4] = [
    (&PCMA, Rate::Hz8000),
    (&PCMU, Rate::Hz8000),
    (&G722, Rate::Hz16000),
    (&TestCodec, Rate::Hz8000),
];

#[test]
fn a_coder_allocates_nothing_after_it_is_made() {
    for (codec, rate) in CODECS {
        let (made, events) = events_on_this_thread(|| {
            (codec.decoder(&Params::default(), rate), codec.encoder(&Params::default(), rate))
        });
        assert!(events >= 1, "the counter counts");
        let (Ok(mut decoder), Ok(mut encoder)) = made else { panic!("the codec runs at {rate:?}") };
        let pcm = [1_000i16; 320];
        let (mut payload, mut out) = ([0u8; 320], [0i16; 1_920]);
        let (_, events) = events_on_this_thread(|| {
            let mut written = 0;
            for _ in 0..50 {
                written = encoder.encode(&pcm, &mut payload).unwrap();
                decoder.decode(&payload[..written], &mut out).unwrap();
            }
            decoder.lost(pcm.len(), Some(&payload[..written]), &mut out);
            decoder.noise(pcm.len(), &mut out);
            decoder.decode(&payload[..written], &mut out).unwrap();
            decoder.reset();
            encoder.reset();
        });
        assert_eq!(events, 0, "{}", codec.name());
    }
}
