//! The codec of the tests' own, through the traits alone.

use media_codec::testkit::TestCodec;
use media_codec::{
    Codec, DecodeError, Decoder, EncodeError, Encoder, Kind, Malformed, Params, Rate, RateRequest,
};

const RATES: [Rate; 2] = [Rate::Hz8000, Rate::Hz16000];

fn coders(rate: Rate) -> (Box<dyn Encoder>, Box<dyn Decoder>) {
    let params = TestCodec.agree("form=1", "form=1").unwrap();
    (TestCodec.encoder(&params, rate).unwrap(), TestCodec.decoder(&params, rate).unwrap())
}

/// `ms` of a sound that changes each millisecond, and that the codec keeps
/// to the bit.
fn steps(rate: Rate, ms: usize, from: u8) -> Vec<i16> {
    let code = |n: usize| from + u8::try_from(n / rate.per_ms() % 100).unwrap();
    (0..ms * rate.per_ms()).map(|n| media_codec::mulaw_decode(code(n))).collect()
}

fn encode(encoder: &mut dyn Encoder, pcm: &[i16]) -> Vec<u8> {
    let mut payload = vec![0; pcm.len()];
    let octets = encoder.encode(pcm, &mut payload).unwrap();
    payload.truncate(octets);
    payload
}

#[test]
fn every_count_of_frames_to_60_ms_comes_back_at_either_rate() {
    for rate in RATES {
        for frames in 1..=12 {
            let (mut encoder, mut decoder) = coders(rate);
            for from in [0, 20] {
                let pcm = steps(rate, frames * 5, from);
                assert_eq!(pcm.len(), frames * encoder.frame());
                let payload = encode(&mut *encoder, &pcm);
                let stated = decoder.inspect(&payload).unwrap();
                assert_eq!((stated.samples, stated.kind), (pcm.len(), Kind::Speech));
                let mut out = vec![0; pcm.len()];
                assert_eq!(decoder.decode(&payload, &mut out), Ok(pcm.len()));
                assert_eq!(out, pcm);
            }
        }
        let (mut encoder, _) = coders(rate);
        let mut out = [0; 2_000];
        assert_eq!(encoder.encode(&steps(rate, 65, 0), &mut out), Err(EncodeError::NoRoom));
        assert_eq!(encoder.encode(&[9_000; 41], &mut out), Err(EncodeError::PartialFrame));
    }
}

#[test]
fn a_hole_ends_with_the_copy_in_the_payload_after_it() {
    for rate in RATES {
        let per_ms = rate.per_ms();
        let (mut encoder, mut decoder) = coders(rate);
        let gone = steps(rate, 20, 30);
        encode(&mut *encoder, &gone);
        let next = encode(&mut *encoder, &steps(rate, 20, 0));
        let mut out = vec![7; 100 * per_ms];
        assert_eq!(decoder.lost(50 * per_ms, Some(&next), &mut out), 50 * per_ms);
        assert!(out[..30 * per_ms].iter().all(|s| *s == 0));
        assert_eq!(out[30 * per_ms..50 * per_ms], gone);
        assert!(out[50 * per_ms..].iter().all(|s| *s == 7));

        assert_eq!(decoder.lost(9, Some(&next), &mut out), 9);
        assert_eq!(out[..9], gone[gone.len() - 9..]);
        assert_eq!(decoder.lost(usize::MAX, Some(&next), &mut out[..40]), 40);
        assert_eq!(decoder.lost(9, None, &mut out), 0);

        encoder.asked(RateRequest::Loss(0));
        let bare = encode(&mut *encoder, &gone);
        assert_eq!(decoder.lost(9, Some(&bare), &mut out), 0, "no loss, no copy");
    }
}

#[test]
fn a_quiet_sound_is_described_once_and_goes_on_as_noise() {
    for rate in RATES {
        let (mut encoder, mut decoder) = coders(rate);
        let quiet = vec![48; 20 * rate.per_ms()];
        let mut out = vec![0; quiet.len()];
        assert_eq!(decoder.noise(out.len(), &mut out), 0, "none described");
        let payload = encode(&mut *encoder, &quiet);
        assert_eq!(decoder.inspect(&payload).unwrap().kind, Kind::Noise);
        assert_eq!(encode(&mut *encoder, &quiet), [], "nothing to send");
        assert_eq!(decoder.decode(&payload, &mut out), Ok(quiet.len()));
        assert_eq!(out[..3], [48, -48, 48]);
        out.fill(0);
        assert_eq!(decoder.noise(5, &mut out), 5);
        assert_eq!(out[..6], [48, -48, 48, -48, 48, 0]);
        decoder.reset();
        assert_eq!(decoder.noise(5, &mut out), 0);
        let speech = encode(&mut *encoder, &steps(rate, 20, 0));
        assert_eq!(decoder.inspect(&speech).unwrap().kind, Kind::Speech);
    }
}

#[test]
fn a_request_in_a_payload_is_stated_and_taken() {
    let (mut encoder, decoder) = coders(Rate::Hz8000);
    let pcm = steps(Rate::Hz8000, 20, 0);
    let mut payload = encode(&mut *encoder, &pcm);
    let asks = |payload: &[u8]| decoder.inspect(payload).unwrap().asks;
    assert_eq!((asks(&payload), TestCodec::mode(&payload)), (None, Some(7)));
    for request in [RateRequest::Mode(2), RateRequest::Loss(0), RateRequest::Loss(100)] {
        TestCodec::ask(&mut payload, request);
        assert_eq!(asks(&payload), Some(request));
        encoder.asked(request);
    }
    assert_eq!(TestCodec::mode(&encode(&mut *encoder, &pcm)), Some(2));
    encoder.reset();
    assert_eq!(TestCodec::mode(&encode(&mut *encoder, &pcm)), Some(7));
}

#[test]
fn a_payload_of_nothing_is_time_alone() {
    let (_, mut decoder) = coders(Rate::Hz8000);
    let nothing = [0xff, 0x24, 0x70];
    assert_eq!(decoder.inspect(&nothing).unwrap().kind, Kind::Nothing);
    let mut out = [7; 160];
    assert_eq!(decoder.decode(&nothing, &mut out), Ok(160));
    assert_eq!(out, [0; 160]);
    assert_eq!(decoder.decode(&nothing, &mut out[..159]), Err(DecodeError::NoRoom));
}

#[test]
fn the_two_forms_are_two_payload_types_and_neither_reads_the_other() {
    let [one, two] = TestCodec.offers() else { panic!("two payload types") };
    let params = [one, two].map(|fmtp| {
        let answer = TestCodec.answer(fmtp).unwrap();
        assert_eq!(answer, *fmtp);
        TestCodec.agree(fmtp, &answer).unwrap()
    });
    assert_eq!(TestCodec.agree(one, two), None);
    assert_eq!(TestCodec.answer("form=3"), None);
    assert_eq!(TestCodec.answer("").as_deref(), Some("form=1"), "the form of no fmtp");

    let rate = Rate::Hz8000;
    for (ours, theirs) in [(params[0], params[1]), (params[1], params[0])] {
        let mut encoder = TestCodec.encoder(&ours, rate).unwrap();
        let payload = encode(&mut *encoder, &steps(rate, 20, 0));
        let inspected = |params: &Params| {
            let decoder = TestCodec.decoder(params, rate).unwrap();
            decoder.inspect(&payload).map(|stated| stated.samples)
        };
        assert_eq!(inspected(&ours), Ok(160));
        assert_eq!(inspected(&theirs), Err(Malformed));
    }
}
