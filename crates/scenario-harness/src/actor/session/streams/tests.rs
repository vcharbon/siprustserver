use super::{fit, slots};

const OWN: &str =
    "v=0\r\ns=-\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\nm=video 20010 RTP/AVP 31\r\n";

fn lines(text: &str) -> Vec<&str> {
    text.lines().filter(|l| l.starts_with("m=")).collect()
}

#[test]
fn every_earlier_slot_keeps_its_place_and_one_not_kept_is_disabled() {
    let layout = slots("m=audio 1 RTP/AVP 0\r\nm=video 2 RTP/AVP 31 34\r\n");
    let out = fit(OWN, &layout, |media, live| live && media == "audio");
    assert_eq!(lines(&out), ["m=audio 20000 RTP/AVP 0", "m=video 0 RTP/AVP 31 34"]);
    assert!(out.contains("a=rtpmap:0 PCMU/8000\r\n"), "{out}");
}

#[test]
fn a_new_stream_follows_the_earlier_ones() {
    let layout = slots("m=audio 1 RTP/AVP 0\r\n");
    let out = fit(OWN, &layout, |media, live| live || media == "video");
    assert_eq!(lines(&out), ["m=audio 20000 RTP/AVP 0", "m=video 20010 RTP/AVP 31"]);
}

#[test]
fn a_disabled_slot_is_reused_by_a_stream_kept_again() {
    let layout = slots("m=audio 1 RTP/AVP 0\r\nm=video 0 RTP/AVP 31\r\n");
    let revived = fit(OWN, &layout, |media, live| live || media == "video");
    assert_eq!(lines(&revived), ["m=audio 20000 RTP/AVP 0", "m=video 20010 RTP/AVP 31"]);
    let left = fit(OWN, &layout, |_, live| live);
    assert_eq!(lines(&left), ["m=audio 20000 RTP/AVP 0", "m=video 0 RTP/AVP 31"]);
}

#[test]
fn a_slot_the_party_has_no_stream_for_stays_disabled() {
    let layout = slots("m=audio 1 RTP/AVP 0\r\nm=audio 3 RTP/AVP 0\r\nm=text 5 RTP/AVP 98\r\n");
    let out = fit(OWN, &layout, |_, _| true);
    assert_eq!(
        lines(&out),
        [
            "m=audio 20000 RTP/AVP 0",
            "m=audio 0 RTP/AVP 0",
            "m=text 0 RTP/AVP 98",
            "m=video 20010 RTP/AVP 31"
        ],
    );
}
