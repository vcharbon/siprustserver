//! The payload format edits of `sdp_codecs` on one description: what each
//! writes reads back as what was asked of it, and the other streams as they
//! were.

use std::collections::BTreeSet;
use std::num::NonZeroU16;

use sip_message::parse_sdp_body;
use sip_message::sdp_codecs::{
    answer_in_formats, audio_formats, with_formats, without_attributes, without_formats,
    AudioEncoding, AudioFormat, AudioFormats,
};

const PTIME: NonZeroU16 = NonZeroU16::new(20).unwrap();

/// Every edit of `sdp`, the formats another description states, `other`, being
/// those left out.
pub fn edits(sdp: &[u8], other: &[u8]) {
    let held = audio_formats(sdp);
    let free = (0..=127).rev().find(|n| held.as_ref().is_none_or(|h| !h.numbers.contains(n)));
    let encoding = Some(AudioEncoding { name: "opus".into(), clock: 48000, channels: 2 });
    let added = AudioFormat { number: free.unwrap_or(0), encoding, fmtp: "a=1;b=2".into() };
    let more = with_formats(sdp, std::slice::from_ref(&added));
    let left_out = audio_formats(other).map(|other| other.numbers).unwrap_or_default();
    let fewer = without_formats(sdp, &left_out);
    let unnamed = without_attributes(sdp, &["mid", "ssrc"]);
    let Some(held) = held else {
        assert!(
            more.is_none() && fewer.is_none() && unnamed.is_none(),
            "a description not understood is left"
        );
        assert!(answer_in_formats(sdp, &[added], PTIME).is_none());
        return;
    };
    if let Some(more) = more {
        let mut want = held.clone();
        want.listed.push(added.clone());
        want.numbers.insert(added.number);
        assert_reads(&more, &want, sdp);
        let again = without_formats(&more, &BTreeSet::from([added.number]));
        assert_reads(&again.expect("the formats it had"), &held, sdp);
    }
    if let Some(fewer) = fewer {
        let mut want = held.clone();
        want.listed.retain(|format| !left_out.contains(&format.number));
        want.numbers.retain(|number| !left_out.contains(number));
        assert_reads(&fewer, &want, sdp);
    }
    if let Some(unnamed) = unnamed {
        assert_reads(&unnamed, &held, sdp);
    }
    for format in held.listed {
        if let Some(answer) = answer_in_formats(sdp, std::slice::from_ref(&format), PTIME) {
            let numbers = BTreeSet::from([format.number]);
            let (listed, ptime) = (vec![format], Some(PTIME));
            let want = AudioFormats { listed, numbers, ptime, maxptime: None };
            assert_reads(&answer, &want, sdp);
        }
    }
}

/// `edited` states `want`, and differs from `given` in one stream at most. Not
/// judged where `given` holds a character the reader stands for a byte with
/// (U+10FF00 to U+10FFFF): its bytes that are no UTF-8 read otherwise once an
/// edit took that character out.
fn assert_reads(edited: &[u8], want: &AudioFormats, given: &[u8]) {
    let read = audio_formats(edited);
    if String::from_utf8_lossy(given).chars().any(|c| c >= '\u{10FF00}') {
        return;
    }
    assert_eq!(read.as_ref(), Some(want));
    let (edited, given) = (parse_sdp_body(edited).unwrap(), parse_sdp_body(given).unwrap());
    assert_eq!(edited.media.len(), given.media.len());
    let changed = edited.media.iter().zip(&given.media).filter(|(now, before)| now != before);
    assert!(changed.count() <= 1, "another stream changed");
    assert_eq!((edited.attributes, edited.origin), (given.attributes, given.origin));
}
