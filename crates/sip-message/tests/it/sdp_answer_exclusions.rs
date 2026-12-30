//! `answer_from_own` over formats of one encoding whose `fmtp` parameters
//! exclude each other: AMR / AMR-WB `mode-set` (RFC 4867 §8.3.1) and H.264
//! `packetization-mode` (RFC 6184 §8.2.2). What the two descriptions leave in
//! doubt stays common, under the parameters the answering party stated.

use sip_message::sdp_answer::BothWays;
use sip_message::{answer_from_own, answer_reoffer_both_ways, FormatPreference};

const ANSWERER: &str = "192.0.2.1";
const OFFERER: &str = "192.0.2.2";

/// One media line at `port` listing `formats`: each its number, its encoding
/// and its `fmtp` attribute lines' parameters.
fn stream(kind: &str, port: u16, formats: &[(u8, &str, &[&str])]) -> String {
    let numbers: Vec<String> = formats.iter().map(|(pt, _, _)| pt.to_string()).collect();
    let mut media = format!("m={kind} {port} RTP/AVP {}\r\n", numbers.join(" "));
    for (pt, encoding, fmtps) in formats {
        media.push_str(&format!("a=rtpmap:{pt} {encoding}\r\n"));
        for params in *fmtps {
            media.push_str(&format!("a=fmtp:{pt} {params}\r\n"));
        }
    }
    media
}

fn description(ip: &str, media: &str) -> String {
    format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n{media}")
}

fn media_of(answer: &[u8]) -> String {
    let answer = std::str::from_utf8(answer).unwrap();
    answer.split_once("t=0 0\r\n").expect("a session part").1.to_string()
}

/// The media section answering `offered` out of `own`.
fn answered(offered: &str, own: &str, preference: FormatPreference) -> String {
    let answer = answer_from_own(
        description(OFFERER, offered).as_bytes(),
        description(ANSWERER, own).as_bytes(),
        preference,
        None,
    );
    media_of(&answer.expect("an answer"))
}

const AMR: &str = "AMR/8000";
const AMR_WB: &str = "AMR-WB/16000";
const H264: &str = "H264/90000";

/// One format of `encoding` on each side, `offered` (98) and `own` (96), each
/// with its `fmtp` attribute lines: the answer's media section.
fn one_to_one(kind: &str, encoding: &str, offered: &[&str], own: &[&str]) -> String {
    answered(
        &stream(kind, 5000, &[(98, encoding, offered)]),
        &stream(kind, 4000, &[(96, encoding, own)]),
        FormatPreference::Offerer,
    )
}

#[track_caller]
fn assert_not_common(kind: &str, encoding: &str, offered: &[&str], own: &[&str]) {
    for (offered, own) in [(offered, own), (own, offered)] {
        assert_eq!(
            one_to_one(kind, encoding, offered, own),
            format!("m={kind} 0 RTP/AVP 98\r\n"),
            "{encoding}: offered {offered:?}, own {own:?}"
        );
    }
}

/// Common, the answer stating `own`'s parameters as written.
#[track_caller]
fn assert_common_as_written(kind: &str, encoding: &str, offered: &[&str], own: &[&str]) {
    for (offered, own) in [(offered, own), (own, offered)] {
        assert_eq!(
            one_to_one(kind, encoding, offered, own),
            stream(kind, 4000, &[(98, encoding, own)]),
            "{encoding}: offered {offered:?}, own {own:?}"
        );
    }
}

#[test]
fn amr_formats_of_disjoint_mode_sets_are_not_common() {
    assert_not_common("audio", AMR, &["mode-set=7"], &["mode-set=0,2,4"]);
    assert_not_common("audio", AMR_WB, &["mode-set=0,1,2"], &["octet-align=0; Mode-Set = 8"]);
}

#[test]
fn a_stream_keeps_its_other_common_format_past_a_disjoint_mode_set() {
    let offered = stream("audio", 5000, &[(98, AMR, &["mode-set=7"]), (8, "PCMA/8000", &[])]);
    let own = stream("audio", 4000, &[(96, AMR, &["mode-set=0,2"]), (8, "PCMA/8000", &[])]);
    assert_eq!(
        answered(&offered, &own, FormatPreference::Offerer),
        stream("audio", 4000, &[(8, "PCMA/8000", &[])])
    );
}

/// RFC 4867 §8.3.1 has a party list one payload type per mode set it
/// supports: the first whose set meets the other side's is the common one,
/// whichever side ranks the formats.
#[test]
fn an_amr_format_pairs_with_the_first_whose_mode_set_meets_its_own() {
    let several = |port| {
        stream(
            "audio",
            port,
            &[(96, AMR, &["mode-set=7"]), (97, AMR, &["mode-set=0,2; mode-change-period=2"])],
        )
    };
    let one = |port| stream("audio", port, &[(98, AMR, &["mode-set=0,2"])]);
    assert_eq!(
        answered(&one(5000), &several(4000), FormatPreference::Offerer),
        stream("audio", 4000, &[(98, AMR, &["mode-set=0,2; mode-change-period=2"])])
    );
    assert_eq!(
        answered(&several(5000), &one(4000), FormatPreference::Answerer),
        stream("audio", 4000, &[(97, AMR, &["mode-set=0,2"])])
    );
}

#[test]
fn an_amr_format_of_an_overlapping_mode_set_answers_as_written() {
    assert_common_as_written(
        "audio",
        AMR,
        &["mode-set=0,2,4,7"],
        &["octet-align=0; mode-set=0,2,5; mode-change-period=2"],
    );
}

fn both_ways(original: &str, reoffer: &str) -> Option<BothWays> {
    let original = description(ANSWERER, original);
    answer_reoffer_both_ways(
        description(OFFERER, reoffer).as_bytes(),
        original.as_bytes(),
        original.as_bytes(),
        "- 1 2 IN IP4 192.0.2.1",
    )
}

/// Each party of an early re-offer is told the other's mode set.
#[test]
fn a_reoffer_of_an_overlapping_mode_set_states_each_partys_own_to_the_other() {
    let original = stream("audio", 4000, &[(96, AMR, &["mode-set=0,2,7"])]);
    let reoffer = stream("audio", 5000, &[(96, AMR, &["mode-set=0,2"])]);
    let answers = both_ways(&original, &reoffer).expect("AMR is common");
    assert_eq!(media_of(&answers.to_reofferer), original);
    assert_eq!(media_of(&answers.to_offerer), reoffer);
}

/// The two answers of an early re-offer agree on refusing the format; with
/// no other in common the re-offer is refused.
#[test]
fn a_reoffer_of_a_disjoint_mode_set_is_answered_both_ways_without_it() {
    let original = stream("audio", 4000, &[(96, AMR, &["mode-set=0,2"]), (8, "PCMA/8000", &[])]);
    let reoffer = stream("audio", 5000, &[(96, AMR, &["mode-set=7"]), (8, "PCMA/8000", &[])]);
    let answers = both_ways(&original, &reoffer).expect("PCMA is common");
    let pcma = |port| stream("audio", port, &[(8, "PCMA/8000", &[])]);
    assert_eq!(media_of(&answers.to_reofferer), pcma(4000));
    assert_eq!(media_of(&answers.to_offerer), pcma(5000));

    let original = stream("audio", 4000, &[(96, AMR, &["mode-set=0,2"])]);
    let reoffer = stream("audio", 5000, &[(96, AMR, &["mode-set=7"])]);
    assert_eq!(both_ways(&original, &reoffer), None);
}

#[test]
fn h264_formats_of_different_packetization_modes_are_not_common() {
    let profile = "profile-level-id=42E01F";
    let mode = |m: u8| format!("{profile};packetization-mode={m}");
    assert_not_common("video", H264, &[&mode(1)], &[&mode(0)]);
    assert_not_common("video", H264, &[&mode(1)], &[&mode(2)]);
    assert_not_common("video", H264, &["packetization-mode=0"], &["Packetization-Mode = 2"]);
}

/// RFC 6184 §8.1 has a party list one payload type per packetization mode it
/// supports: the one of the offered mode answers.
#[test]
fn an_h264_format_pairs_with_the_first_of_its_packetization_mode() {
    let own = stream(
        "video",
        4000,
        &[
            (96, H264, &["profile-level-id=42801F;packetization-mode=0"]),
            (97, H264, &["profile-level-id=42801F;packetization-mode=1;max-fs=3600"]),
        ],
    );
    let offered =
        stream("video", 5000, &[(98, H264, &["profile-level-id=42801F;packetization-mode=1"])]);
    assert_eq!(
        answered(&offered, &own, FormatPreference::Offerer),
        stream(
            "video",
            4000,
            &[(98, H264, &["profile-level-id=42801F;packetization-mode=1;max-fs=3600"])]
        )
    );
}

#[test]
fn a_mode_set_one_side_alone_states_or_nobody_can_read_excludes_nothing() {
    for doubtful in [
        &[][..],
        &["mode-change-period=2"],
        &["mode-set"],
        &["mode-set="],
        &["mode-set=0-2"],
        &["mode-set=+0"],
        &["mode-set=0,,2"],
        &["mode-set=0,8"],
        &["mode-set=0; mode-set=2"],
        &["mode-set=0", "mode-set=2"],
        &["mode-change-period=2", "mode-set=0"],
    ] {
        assert_common_as_written("audio", AMR, &["mode-set=7"], doubtful);
    }
}

#[test]
fn a_packetization_mode_one_side_alone_states_or_nobody_can_read_excludes_nothing() {
    for doubtful in [
        &[][..],
        &["profile-level-id=42E01F"],
        &["packetization-mode"],
        &["packetization-mode="],
        &["packetization-mode=3"],
        &["packetization-mode=+0"],
        &["packetization-mode=0;packetization-mode=2"],
        &["packetization-mode=0", "packetization-mode=2"],
        &["profile-level-id=42E01F", "packetization-mode=0"],
    ] {
        assert_common_as_written("video", H264, &["packetization-mode=1"], doubtful);
    }
}

/// RFC 6184 §8.1: a decoder of one profile may decode another's streams.
#[test]
fn an_h264_profile_or_level_excludes_nothing() {
    for (a, b) in [
        ("42E01F", "42801F"),
        ("42E01F", "42e00a"),
        ("42E01F", "4D801F"),
        ("42801F", "4D001F"),
        ("42801F", "64001F"),
        ("4D001F", "64001F"),
    ] {
        let id = |p: &str| format!("packetization-mode=1; profile-level-id={p}");
        assert_common_as_written("video", H264, &[&id(a)], &[&id(b)]);
    }
}

/// No other parameter, and no other encoding's, is compared.
#[test]
fn a_parameter_of_another_encoding_excludes_nothing() {
    assert_common_as_written("audio", "opus/48000/2", &["mode-set=0"], &["mode-set=7"]);
    assert_common_as_written(
        "video",
        "VP8/90000",
        &["packetization-mode=0"],
        &["packetization-mode=1"],
    );
    assert_common_as_written("audio", AMR, &["mode-change-period=1"], &["mode-change-period=2"]);
}

const H263: &str = "H263/90000";

/// Offered 34, which its line binds to H.264 of packetization mode 1.
fn answered_to_a_rebound_34(own: &[(u8, &str, &[&str])], preference: FormatPreference) -> String {
    let offered = stream("video", 5000, &[(34, H264, &["packetization-mode=1"])]);
    answered(&offered, &stream("video", 4000, own), preference)
}

const PREFERENCES: [FormatPreference; 2] = [FormatPreference::Offerer, FormatPreference::Answerer];

/// The same static number bound to another encoding on each side does not
/// stand in for the format an exclusion took out, whichever side binds it.
#[test]
fn an_excluded_format_gives_no_way_to_another_encoding_of_the_same_number() {
    let excluded: &[&str] = &["packetization-mode=0"];
    let common: &[&str] = &["packetization-mode=1"];
    for preference in PREFERENCES {
        let own = [(96, H264, excluded), (34, H263, &[][..])];
        assert_eq!(answered_to_a_rebound_34(&own, preference), "m=video 0 RTP/AVP 34\r\n");
        let own = [(96, H264, excluded), (34, H263, &[][..]), (97, H264, common)];
        assert_eq!(
            answered_to_a_rebound_34(&own, preference),
            stream("video", 4000, &[(34, H264, common)])
        );
        let offered = stream("video", 5000, &[(96, H264, excluded), (34, H263, &[])]);
        let own = stream("video", 4000, &[(34, H264, common)]);
        assert_eq!(answered(&offered, &own, preference), "m=video 0 RTP/AVP 96 34\r\n");
    }
}

/// The same static number is common by number where no format before it was
/// taken out, and where both sides bind it to one encoding.
#[test]
fn a_static_number_is_common_by_number_beside_an_excluded_format() {
    let excluded: &[&str] = &["packetization-mode=0"];
    let common: &[&str] = &["packetization-mode=1"];
    for preference in PREFERENCES {
        for own in [&[(34, H263, &[][..])][..], &[(34, H263, &[][..]), (96, H264, excluded)][..]] {
            assert_eq!(
                answered_to_a_rebound_34(own, preference),
                stream("video", 4000, &[(34, H264, &[])])
            );
        }
        let own = [(96, H264, excluded), (34, H264, common)];
        assert_eq!(
            answered_to_a_rebound_34(&own, preference),
            stream("video", 4000, &[(34, H264, common)])
        );
    }
}
