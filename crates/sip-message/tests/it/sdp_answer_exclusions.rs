//! `answer_from_own` over formats of one encoding whose `fmtp` parameters
//! exclude each other: AMR / AMR-WB `mode-set` (RFC 4867 §8.3.1) and H.264
//! `packetization-mode` and sub-profile (RFC 6184 §8.2.2). What the two
//! descriptions leave in doubt stays common.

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

/// RFC 4867 §8.3.1: an answer returns the mode set of the offer unmodified.
#[test]
fn an_answer_states_the_offered_mode_set_where_the_two_overlap() {
    assert_eq!(
        one_to_one(
            "audio",
            AMR,
            &["mode-set=0,2,4,7"],
            &["octet-align=0; mode-set=0,2,5; mode-change-period=2"],
        ),
        stream(
            "audio",
            4000,
            &[(98, AMR, &["octet-align=0; mode-set=0,2,4,7; mode-change-period=2"])]
        )
    );
}

/// The two answers of an early re-offer agree on refusing the format; with
/// no other in common the re-offer is refused.
#[test]
fn a_reoffer_of_a_disjoint_mode_set_is_answered_both_ways_without_it() {
    let both = |original: &str, reoffer: &str| {
        let original = description(ANSWERER, original);
        answer_reoffer_both_ways(
            description(OFFERER, reoffer).as_bytes(),
            original.as_bytes(),
            original.as_bytes(),
            "- 1 2 IN IP4 192.0.2.1",
        )
    };
    let original = stream("audio", 4000, &[(96, AMR, &["mode-set=0,2"]), (8, "PCMA/8000", &[])]);
    let reoffer = stream("audio", 5000, &[(96, AMR, &["mode-set=7"]), (8, "PCMA/8000", &[])]);
    let answers = both(&original, &reoffer).expect("PCMA is common");
    let pcma = |port| stream("audio", port, &[(8, "PCMA/8000", &[])]);
    assert_eq!(media_of(&answers.to_reofferer), pcma(4000));
    assert_eq!(media_of(&answers.to_offerer), pcma(5000));

    let original = stream("audio", 4000, &[(96, AMR, &["mode-set=0,2"])]);
    let reoffer = stream("audio", 5000, &[(96, AMR, &["mode-set=7"])]);
    assert_eq!(both(&original, &reoffer), None);
}

#[test]
fn h264_formats_of_different_packetization_modes_are_not_common() {
    let profile = "profile-level-id=42E01F";
    let mode = |m: u8| format!("{profile};packetization-mode={m}");
    assert_not_common("video", H264, &[&mode(1)], &[&mode(0)]);
    assert_not_common("video", H264, &[&mode(1)], &[&mode(2)]);
    assert_not_common("video", H264, &[&mode(1)], &[profile]);
    assert_not_common("video", H264, &[&mode(1)], &[]);
}

/// The sub-profiles of RFC 6184 §8.1, table 5.
#[test]
fn h264_formats_of_different_profiles_are_not_common() {
    let (constrained_baseline, baseline, main, extended, high, high10, high10_intra) =
        ("42E01F", "42801F", "4D001F", "58001F", "64001F", "6E001F", "6E101F");
    for (a, b) in [
        (constrained_baseline, baseline),
        (constrained_baseline, main),
        (baseline, high),
        (main, high),
        (main, extended),
        (high10, high10_intra),
    ] {
        let id = |p: &str| format!("packetization-mode=1; profile-level-id={p}");
        assert_not_common("video", H264, &[&id(a)], &[&id(b)]);
    }
}

/// RFC 6184 §8.1 has a party list one payload type per packetization mode and
/// sub-profile it supports: the one of the offered configuration answers.
#[test]
fn an_h264_format_pairs_with_the_first_of_its_configuration() {
    let own = stream(
        "video",
        4000,
        &[
            (96, H264, &["profile-level-id=42801F;packetization-mode=0"]),
            (97, H264, &["profile-level-id=64001F;packetization-mode=1"]),
            (99, H264, &["profile-level-id=42801F;packetization-mode=1;max-fs=3600"]),
        ],
    );
    let offered =
        stream("video", 5000, &[(98, H264, &["profile-level-id=428016;packetization-mode=1"])]);
    let answer = stream(
        "video",
        4000,
        &[(98, H264, &["profile-level-id=42801F;packetization-mode=1;max-fs=3600"])],
    );
    assert_eq!(answered(&offered, &own, FormatPreference::Offerer), answer);
}

#[test]
fn a_mode_set_one_side_alone_states_or_nobody_can_read_excludes_nothing() {
    for doubtful in [
        &[][..],
        &["mode-change-period=2"],
        &["mode-set"],
        &["mode-set="],
        &["mode-set=0-2"],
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
fn an_h264_configuration_nobody_can_read_excludes_nothing() {
    let stated = "profile-level-id=42E01F;packetization-mode=1";
    for doubtful in [
        "packetization-mode=1",
        "profile-level-id=42E01;packetization-mode=1",
        "profile-level-id=+4D01F;packetization-mode=1",
        "profile-level-id=640C1F;packetization-mode=1",
        "profile-level-id=64001F;profile-level-id=42E01F;packetization-mode=1",
        "profile-level-id=42E01F;packetization-mode=3",
        "profile-level-id=42E01F;packetization-mode",
        "profile-level-id=42E01F;packetization-mode=0;packetization-mode=1",
    ] {
        assert_common_as_written("video", H264, &[stated], &[doubtful]);
    }
    let split = ["profile-level-id=42E01F", "packetization-mode=1"];
    assert_common_as_written("video", H264, &[stated], &split);
}

/// RFC 6184 §8.2.2: the level part is changeable (level 1b's
/// `constraint_set3_flag` included), and table 5 spells one sub-profile
/// several ways.
#[test]
fn the_h264_level_and_an_equivalent_profile_exclude_nothing() {
    for (a, b) in [
        ("42E01F", "42e00a"),
        ("42E01F", "42F00B"),
        ("4D001F", "4D100B"),
        ("42E01F", "4D801F"),
        ("42E01F", "58C01F"),
        ("42801F", "58801F"),
        ("64001F", "640028"),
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
