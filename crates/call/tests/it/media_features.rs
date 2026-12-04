//! A route's media features through the positional codec (ADR-0008): every
//! combination of the media features stated and unstated survives
//! encode→decode, whichever of them a route leaves out.

use crate::common::representative_call;
use call::features::{Crossing, MediaBeforeAnswer, MediaSource, MediaSources};
use call::{CallBodyCodec, MsgpackCodec};

/// Each combination of the media sources and what crosses before the answer,
/// stated or not, decodes to the call encoded.
#[test]
fn every_combination_of_the_media_features_round_trips() {
    let codec = MsgpackCodec::new();
    let sources = MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated };
    let before =
        MediaBeforeAnswer { from_caller: Crossing::Withheld, from_callee: Crossing::Allowed };
    for (stated_sources, stated_before) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let mut call = representative_call();
        let features = call.features.as_mut().expect("the representative call has features");
        features.media_sources = stated_sources.then_some(sources);
        features.media_before_answer = stated_before.then_some(before);
        let decoded = codec.decode(&codec.encode(&call).unwrap());
        let decoded = decoded.unwrap_or_else(|e| {
            panic!("sources {stated_sources}, before the answer {stated_before}: {e}")
        });
        assert_eq!(decoded, call, "sources {stated_sources}, before the answer {stated_before}");
    }
}
