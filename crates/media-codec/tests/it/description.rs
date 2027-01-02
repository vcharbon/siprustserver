//! What each codec says of itself to a description.

use media_codec::{Codec, Params, Rate, G722, PCMA, PCMU};

/// The rtpmap, without its payload type.
fn rtpmap(codec: &dyn Codec) -> String {
    let channels = codec.channels().map(|n| format!("/{n}")).unwrap_or_default();
    format!("{}/{}{channels}", codec.name(), codec.rtp_clock())
}

#[test]
fn a_codec_gives_its_rtpmap_and_static_type() {
    let told = |codec: &dyn Codec| (rtpmap(codec), codec.static_type());
    assert_eq!(told(&PCMA), ("PCMA/8000".into(), Some(8)));
    assert_eq!(told(&PCMU), ("PCMU/8000".into(), Some(0)));
    assert_eq!(told(&G722), ("G722/8000".into(), Some(9)), "its clock is not its rate");
}

#[test]
fn a_coder_is_made_for_the_codecs_rates_and_refused_for_another() {
    for codec in [&PCMA as &dyn Codec, &PCMU, &G722] {
        for rate in [Rate::Hz8000, Rate::Hz16000] {
            let made = codec.rates().holds(rate);
            assert_eq!(codec.decoder(&Params::default(), rate).is_ok(), made);
            assert_eq!(codec.encoder(&Params::default(), rate).is_ok(), made);
        }
    }
    assert!(PCMA.rates().holds(Rate::Hz8000) && G722.rates().holds(Rate::Hz16000));
}
