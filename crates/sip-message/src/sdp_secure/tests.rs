use super::*;
use crate::sdp_sealed::KeyHandle;

const GCM_256: &str = "AEAD_AES_256_GCM";
const GCM_128: &str = "AEAD_AES_128_GCM";
const SHA1_80: &str = "AES_CM_128_HMAC_SHA1_80";
const ALL: [&str; 3] = [GCM_256, GCM_128, SHA1_80];

fn handle(byte: u8) -> KeyHandle {
    KeyHandle::new([byte; 16], [0; 4])
}

fn line(tag: &str, suite: &str, key: u8) -> CryptoLine {
    CryptoLine { tag: tag.into(), suite: suite.into(), key: Ok(handle(key)) }
}

fn refused(tag: &str, suite: &str) -> CryptoLine {
    CryptoLine { key: Err(RefusedKey::Suite), ..line(tag, suite, 0) }
}

fn stream(profile: StreamProfile, lines: &[CryptoLine]) -> StreamSecurity {
    StreamSecurity { profile, lines: lines.to_vec() }
}

const HEAD: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n";

#[test]
fn the_security_read_is_the_anchored_streams() {
    let sealed = |tag, key| line(tag, SHA1_80, key);
    let sdp = format!(
        "{HEAD}{}\r\nm=audio 0 RTP/SAVP 0\r\n{}\r\nm=audio 5004 RTP/SAVP 0\r\na=ptime:20\r\n\
         {}\r\n{}\r\nm=audio 5006 RTP/AVP 0\r\n{}\r\n",
        sealed("1", 1),
        sealed("2", 2),
        sealed("3", 3),
        refused("4", "unknown"),
        sealed("5", 5),
    );
    let want = stream(StreamProfile::Secured, &[sealed("3", 3), refused("4", "unknown")]);
    assert_eq!(stream_security(sdp.as_bytes()), Some(want));
    assert_eq!(stream_security(format!("{HEAD}m=audio 0 RTP/SAVP 0\r\n").as_bytes()), None);
    for (transport, profile) in [
        ("RTP/AVP", StreamProfile::Plain),
        ("RTP/AVPF", StreamProfile::Other),
        ("RTP/SAVPF", StreamProfile::OtherSecured),
        ("UDP/TLS/RTP/SAVP", StreamProfile::OtherSecured),
    ] {
        let sdp = format!("{HEAD}m=audio 5004 {transport} 0\r\n");
        assert_eq!(stream_security(sdp.as_bytes()).unwrap().profile, profile, "{transport}");
    }
}

#[test]
fn lines_of_one_tag_are_all_refused() {
    let sdp = format!(
        "{HEAD}m=audio 5004 RTP/SAVP 0\r\n{}\r\n{}\r\n{}\r\n",
        line("1", GCM_256, 1),
        line("1", GCM_128, 2),
        line("2", SHA1_80, 3),
    );
    let read = stream_security(sdp.as_bytes()).unwrap();
    assert_eq!(accept_offer(&read, &ALL, &[]), Ok(&line("2", SHA1_80, 3)));
    assert_eq!(read.lines[0].key, Err(RefusedKey::TagRepeated));
}

/// Everything that keys a stream goes, wherever it stands, and what is not
/// the anchored stream's keeps its profile.
#[test]
fn a_plain_party_is_given_rtp_avp_and_no_key() {
    let keys = "k=prompt\r\na=fingerprint:sha-256 AB\r\na=setup:actpass\r\na=tls-id:1\r\n";
    let sdp = format!(
        "{HEAD}{keys}m=audio 5004/2  RTP/SAVP\t0 8\r\n{}\r\n{keys}a=ptime:20\r\nm=audio 0 RTP/SAVP 0\r\n\
         a=crypto:1 x y\r\n",
        line("1", SHA1_80, 1)
    );
    let want =
        format!("{HEAD}m=audio 5004/2 RTP/AVP\t0 8\r\na=ptime:20\r\nm=audio 0 RTP/SAVP 0\r\n");
    let given = secure_description(sdp.as_bytes(), StatedSecurity::Plain);
    assert_eq!(String::from_utf8(given).unwrap(), want);
}

#[test]
fn a_secured_party_is_given_rtp_savp_and_the_lines_in_its_streams_block() {
    let lines = [line("1", GCM_256, 1), line("2", SHA1_80, 2)];
    let stated = format!("{}\r\n{}\r\n", lines[0], lines[1]);
    let other = "m=video 0 RTP/AVP 31\r\n";
    for (sdp, want) in [
        (
            format!("{HEAD}m=audio 5004 RTP/AVP 0\r\na=sendonly\r\n{other}"),
            format!("{HEAD}m=audio 5004 RTP/SAVP 0\r\na=sendonly\r\n{stated}{other}"),
        ),
        (
            format!("{HEAD}{other}m=audio 5004 RTP/AVP 0"),
            format!("{HEAD}{other}m=audio 5004 RTP/SAVP 0\r\n{stated}"),
        ),
        (format!("{HEAD}{other}"), format!("{HEAD}{other}")),
    ] {
        let given = secure_description(sdp.as_bytes(), StatedSecurity::Secured(&lines));
        assert_eq!(String::from_utf8(given).unwrap(), want);
    }
}

#[test]
fn an_offer_is_taken_by_its_first_line_that_is_valid_and_allowed() {
    let lines =
        [refused("4", "AES_CM_128_HMAC_SHA1_32"), line("7", SHA1_80, 1), line("9", GCM_256, 2)];
    let offer = stream(StreamProfile::Secured, &lines);
    assert_eq!(accept_offer(&offer, &ALL, &[]), Ok(&lines[1]));
    assert_eq!(accept_offer(&offer, &[GCM_256, GCM_128], &[]), Ok(&lines[2]));
    assert_eq!(accept_offer(&offer, &[GCM_128], &[]), Err(OfferRefused::NoSuite));
    let own = KeyHandle::new([1; 16], [9; 4]);
    assert_eq!(accept_offer(&offer, &ALL, &[own.name()]), Err(OfferRefused::OwnKeyReturned));
}

#[test]
fn an_offer_of_another_profile_is_refused_whatever_its_lines() {
    let lines = [line("1", GCM_256, 1)];
    for profile in [StreamProfile::Plain, StreamProfile::OtherSecured, StreamProfile::Other] {
        let offer = stream(profile, &lines);
        assert_eq!(accept_offer(&offer, &ALL, &[]), Err(OfferRefused::NoSrtp), "{profile:?}");
        let later = accept_later_offer(&offer, GCM_256, &[]);
        assert_eq!(later, Err(OfferRefused::Downgrade), "{profile:?}");
    }
}

#[test]
fn a_plain_party_may_state_key_lines_but_no_srtp() {
    use StreamProfile::{Other, OtherSecured, Plain, Secured};
    let lines = [line("1", GCM_256, 1)];
    for (profile, taken) in [(Plain, true), (Other, true), (Secured, false), (OtherSecured, false)]
    {
        let want = if taken { Ok(()) } else { Err(OfferRefused::SrtpNotAllowed) };
        assert_eq!(accept_plain_offer(&stream(profile, &lines)), want, "{profile:?}");
    }
}

#[test]
fn a_later_offer_is_taken_in_the_suite_in_use_alone() {
    let lines = [line("1", GCM_256, 1), line("2", SHA1_80, 2)];
    let offer = stream(StreamProfile::Secured, &lines);
    assert_eq!(accept_later_offer(&offer, SHA1_80, &[]), Ok(&lines[1]));
    assert_eq!(accept_later_offer(&offer, GCM_128, &[]), Err(OfferRefused::SuiteChanged));
    let own = accept_later_offer(&offer, SHA1_80, &[handle(2).name()]);
    assert_eq!(own, Err(OfferRefused::OwnKeyReturned));
}

#[test]
fn an_answer_is_one_line_of_those_offered_under_a_key_of_its_authors() {
    let offered = [line("1", GCM_256, 1), line("2", SHA1_80, 2)];
    let ours = [handle(1), handle(2)].map(|ours| ours.name());
    let judged = |profile, lines: &[CryptoLine]| {
        accept_answer(&stream(profile, lines), &offered, &ours).cloned()
    };
    let good = line("2", SHA1_80, 7);
    let secured = StreamProfile::Secured;
    assert_eq!(judged(secured, std::slice::from_ref(&good)), Ok(good.clone()));
    let bad = Err(AnswerRefused::BadAnswer);
    assert_eq!(judged(secured, &[]), bad);
    assert_eq!(judged(secured, &[good.clone(), line("1", GCM_256, 8)]), bad);
    assert_eq!(judged(secured, &[line("1", SHA1_80, 7)]), bad, "the tag of another line");
    assert_eq!(judged(secured, &[line("3", SHA1_80, 7)]), bad);
    assert_eq!(judged(secured, &[refused("2", SHA1_80)]), bad);
    assert_eq!(judged(StreamProfile::Plain, &[good]), bad, "a downgrade");
    let own = judged(secured, &[line("2", SHA1_80, 1)]);
    assert_eq!(own, Err(AnswerRefused::OwnKeyReturned));
}
