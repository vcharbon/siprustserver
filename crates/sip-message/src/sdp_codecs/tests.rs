use super::*;

const HEAD: &str =
    "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nb=AS:200\r\nt=0 0\r\n";

/// An offer of two codecs, comfort noise and events, a video stream after it.
const OFFER: &str = "m=audio 5004 RTP/AVP 0 96 13 101\r\na=rtpmap:96 opus/48000/2\r\n\
                     a=fmtp:96 useinbandfec=1\r\na=rtcp-fb:96 nack\r\na=rtpmap:101 telephone-event/8000\r\n\
                     a=fmtp:101 0-15\r\na=sendrecv\r\nm=video 5008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";

fn sdp(media: &str) -> Vec<u8> {
    format!("{HEAD}{media}").into_bytes()
}

fn encoding(name: &str, clock: u32, channels: u8) -> AudioEncoding {
    AudioEncoding { name: name.into(), clock, channels }
}

fn format(number: u8, name: &str, fmtp: &str) -> AudioFormat {
    AudioFormat { number, encoding: Some(encoding(name, 8000, 1)), fmtp: fmtp.into() }
}

fn unnamed(number: u8) -> AudioFormat {
    AudioFormat { number, encoding: None, fmtp: String::new() }
}

fn listed(media: &str) -> Option<Vec<AudioFormat>> {
    audio_formats(&sdp(media)).map(|formats| formats.listed)
}

fn numbers(media: &str) -> Vec<u8> {
    audio_formats(&sdp(media)).unwrap().numbers.into_iter().collect()
}

fn text(edited: Option<Vec<u8>>) -> Option<String> {
    edited.map(|sdp| String::from_utf8(sdp).unwrap())
}

fn whole(media: &str) -> Option<String> {
    Some(format!("{HEAD}{media}"))
}

fn added(media: &str, formats: &[AudioFormat]) -> Option<String> {
    text(with_formats(&sdp(media), formats))
}

fn without(media: &str, left_out: &[u8]) -> Option<String> {
    text(without_formats(&sdp(media), &left_out.iter().copied().collect()))
}

fn answered(media: &str, formats: &[AudioFormat]) -> Option<String> {
    text(answer_in_formats(&sdp(media), formats, NonZeroU16::new(20).unwrap()))
}

#[test]
fn the_formats_are_the_anchored_streams_in_order_a_static_one_by_its_assignment() {
    let opus = AudioFormat {
        number: 96,
        encoding: Some(encoding("opus", 48000, 2)),
        fmtp: "useinbandfec=1".into(),
    };
    let want = vec![
        format(0, "PCMU", ""),
        opus,
        format(13, "CN", ""),
        format(101, "telephone-event", "0-15"),
    ];
    assert_eq!(listed(OFFER), Some(want.clone()));
    let behind = format!("m=video 5008 RTP/AVP 31\r\nm=audio 0 RTP/AVP 8\r\n{OFFER}");
    assert_eq!(listed(&behind), Some(want));
}

#[test]
fn a_number_bound_twice_or_listed_twice_is_read_once_by_the_first() {
    let media =
        "m=audio 5004 RTP/SAVP 8 97 8 97\r\na=rtpmap:97 G722/8000\r\na=rtpmap:97 L16/8000\r\n\
                 a=fmtp:97 a=1\r\na=fmtp:97 b=2\r\n";
    assert_eq!(listed(media), Some(vec![format(8, "PCMA", ""), format(97, "G722", "a=1")]));
}

#[test]
fn a_format_with_no_rtpmap_that_reads_has_no_encoding() {
    for rtpmap in
        ["", "a=rtpmap:0 PCMU\r\n", "a=rtpmap:0 PCMU/0\r\n", "a=rtpmap:0 PCMU/8000/1/1\r\n"]
    {
        let want = if rtpmap.is_empty() { format(0, "PCMU", "") } else { unnamed(0) };
        let media = format!("m=audio 5004 RTP/AVP 97 0\r\n{rtpmap}");
        assert_eq!(listed(&media), Some(vec![unnamed(97), want]), "{rtpmap:?}");
    }
}

#[test]
fn an_encoding_is_the_same_in_any_case_and_not_at_another_clock_or_channel_count() {
    let pcma = encoding("PCMA", 8000, 1);
    let stated = listed("m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 pcma/8000/1\r\n").unwrap();
    assert!(pcma.is_same(stated[0].encoding.as_ref().unwrap()));
    for other in [encoding("PCMU", 8000, 1), encoding("PCMA", 16000, 1), encoding("PCMA", 8000, 2)]
    {
        assert!(!pcma.is_same(&other), "{other:?}");
    }
}

/// A number a line of the block names is used, listed or not, leading zeros
/// and all; one of another stream, and one over 127, is not.
#[test]
fn a_number_is_used_where_any_line_of_the_stream_names_it() {
    let media = "m=audio 5004 RTP/AVP 0\r\na=rtpmap:127 X/8000\r\na=FMTP:126 x\r\n\
                 a=rtcp-fb:125 nack\r\na=rtcp-fb:* nack\r\na=rtpmap:0124\tX/8000\r\na=rtpmap:200 X/8000\r\n\
                 a=rtpmap:376 X/8000\r\na=ptime:20\r\nm=video 5008 RTP/AVP 123\r\na=rtpmap:123 H264/90000\r\n";
    assert_eq!(numbers(media), [0, 124, 125, 126, 127]);
    assert_eq!(listed(media), Some(vec![format(0, "PCMU", "")]));
}

/// A description whose formats are not payload types is not understood: it has
/// no formats, and no edit touches it.
#[test]
fn a_description_not_understood_is_left_as_it_is() {
    for media in [
        "",
        "m=video 5004 RTP/AVP 96\r\n",
        "m=audio 0 RTP/AVP 0\r\n",
        "m=audio 5004 RTP/AVP\r\n",
        "m=audio 5004\r\n",
        "m=audio 5004 RTP/AVP 0 128\r\n",
        "m=audio 5004 RTP/AVP 0 300\r\n",
        "m=audio 5004 RTP/AVP 0 -1\r\n",
        "m=audio 5004 RTP/AVP 0 008\r\n",
        "m=audio 5004 RTP/AVP 0 t38\r\n",
        "m=audio 5004 udptl 0\r\n",
    ] {
        assert_eq!(listed(media), None, "{media:?}");
        assert_eq!(added(media, &[format(8, "PCMA", "")]), None, "{media:?}");
        assert_eq!(without(media, &[0]), None, "{media:?}");
        assert_eq!(answered(media, &[format(8, "PCMA", "")]), None, "{media:?}");
    }
    assert_eq!(audio_formats(b"m=audio 5004 RTP/AVP 0\r\n"), None, "no v= line");
}

#[test]
fn formats_are_added_last_and_every_other_byte_rides() {
    let g722 = format(9, "G722", "");
    let opus = AudioFormat {
        number: 127,
        encoding: Some(encoding("opus", 48000, 2)),
        fmtp: "maxplaybackrate=16000".into(),
    };
    let want = OFFER.replace(" 13 101\r\n", " 13 101 9 127\r\n").replace(
        "a=sendrecv\r\n",
        "a=sendrecv\r\na=rtpmap:9 G722/8000\r\na=rtpmap:127 opus/48000/2\r\na=fmtp:127 maxplaybackrate=16000\r\n",
    );
    assert_eq!(added(OFFER, &[g722, opus]), whole(&want));
    assert_eq!(added(OFFER, &[]), whole(OFFER));
}

/// The ends a block may have: no line ending, LF alone, a blank line after it.
#[test]
fn formats_are_added_in_the_line_ending_of_the_stream_before_what_is_blank() {
    let pcma = [format(8, "PCMA", "")];
    let line = "a=rtpmap:8 PCMA/8000";
    for (media, want) in [
        ("m=audio 5004 RTP/AVP 0", format!("m=audio 5004 RTP/AVP 0 8\r\n{line}\r\n")),
        ("m=audio 5004 RTP/AVP 0\r", format!("m=audio 5004 RTP/AVP 0 8\r\n{line}\r\n")),
        ("m=audio 5004 RTP/AVP 0 \n", format!("m=audio 5004 RTP/AVP 0 8\n{line}\n")),
        ("m=audio 5004 RTP/AVP 0\na=x", format!("m=audio 5004 RTP/AVP 0 8\na=x\n{line}\n")),
        ("m=audio 5004 RTP/AVP 0\r\n\r\n", format!("m=audio 5004 RTP/AVP 0 8\r\n{line}\r\n\r\n")),
    ] {
        assert_eq!(added(media, &pcma), whole(&want), "{media:?}");
    }
}

/// RFC 4566 §5: a byte that is no UTF-8 rides.
#[test]
fn a_description_that_is_not_utf8_keeps_its_bytes() {
    let given = b"v=0\r\ns=Caf\xe9\r\nm=audio 5004 RTP/AVP 0\r\na=x:\xff\r\n";
    let want =
        b"v=0\r\ns=Caf\xe9\r\nm=audio 5004 RTP/AVP 0 8\r\na=x:\xff\r\na=rtpmap:8 PCMA/8000\r\n";
    assert_eq!(with_formats(given, &[format(8, "PCMA", "")]).as_deref(), Some(&want[..]));
}

#[test]
fn a_format_whose_number_is_used_is_not_added() {
    let orphan = "m=audio 5004 RTP/AVP 0\r\na=rtpmap:8 L16/8000\r\n";
    assert_eq!(added(orphan, &[format(9, "G722", ""), format(8, "PCMA", "")]), None);
    let media = "m=audio 5004 RTP/AVP 0\r\n";
    assert_eq!(added(media, &[format(8, "PCMA", ""), format(8, "PCMA", "")]), None);
    assert!(added(media, &[format(8, "PCMA", "")]).is_some());
}

/// Nothing written ends its line or names two things.
#[test]
fn a_format_that_is_not_to_be_written_is_refused() {
    let media = "m=audio 5004 RTP/AVP 0\r\n";
    let named = |name, clock, channels| AudioFormat {
        number: 97,
        encoding: Some(encoding(name, clock, channels)),
        fmtp: String::new(),
    };
    for refused in [
        unnamed(97),
        format(128, "X", ""),
        named("", 8000, 1),
        named("X/Y", 8000, 1),
        named("X Y", 8000, 1),
        named("X\r\na=sendonly", 8000, 1),
        named("X", 0, 1),
        named("X", 8000, 0),
        format(97, "X", "a=1\r\na=sendonly"),
        format(97, "X", "a=1\na=sendonly"),
        format(97, "X", "\u{10FFE9}"),
    ] {
        assert_eq!(added(media, std::slice::from_ref(&refused)), None, "{refused:?}");
        assert_eq!(answered(media, std::slice::from_ref(&refused)), None, "{refused:?}");
    }
}

#[test]
fn a_format_left_out_takes_its_lines_and_no_other() {
    let want = "m=audio 5004 RTP/AVP 0 101\r\na=rtpmap:101 telephone-event/8000\r\n\
                a=fmtp:101 0-15\r\na=sendrecv\r\nm=video 5008 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
    assert_eq!(without(OFFER, &[13, 96, 40]), whole(want));
    assert_eq!(without(OFFER, &[40]), whole(OFFER));
    assert_eq!(without(OFFER, &[0, 13, 96, 101]), None, "no format is left");
}

/// Comfort noise, listed twice, and a binding listed nowhere.
#[test]
fn each_mention_of_a_number_left_out_goes() {
    let media =
        "m=audio  5004/2\tRTP/AVP 13 0 13\r\na=rtpmap:13 CN/8000\r\na=RTPMAP:013 CN/8000\r\n\
                 a=fmtp:97 x\r\na=rtcp-fb:* nack\r\n";
    let want = "m=audio 5004/2 RTP/AVP 0\r\na=rtcp-fb:* nack\r\n";
    assert_eq!(without(media, &[13, 97]), whole(want));
}

/// The reader takes an `m=` line with blanks before its type: the line written
/// has each of its fields.
#[test]
fn an_m_line_with_blanks_before_its_type_is_listed_whole() {
    let media = "m= \taudio 5004 RTP/AVP 0 13\r\n";
    assert_eq!(without(media, &[13]), whole("m=audio 5004 RTP/AVP 0\r\n"));
    let answer = "m=audio 5004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\n";
    assert_eq!(answered(media, &[format(8, "PCMA", "")]), whole(answer));
}

#[test]
fn an_answer_in_other_formats_keeps_nothing_about_its_authors_own() {
    let answer = "m=audio 5004 RTP/SAVP 9 13 101\r\ni=voice\r\nc=IN IP4 192.0.2.7\r\nb=AS:80\r\n\
                  a=crypto:1 x\r\na=rtpmap:9 G722/8000\r\na=rtpmap:101 telephone-event/8000\r\n\
                  a=fmtp:101 0-15\r\na=rtcp-fb:* nack\r\na=ptime:30\r\na=maxptime:60\r\na=rtcp:5010\r\n\
                  a=recvonly\r\nm=video 0 RTP/AVP 96\r\nb=AS:1\r\n";
    let want = "m=audio 5004 RTP/SAVP 8 100\r\ni=voice\r\nc=IN IP4 192.0.2.7\r\n\
                a=crypto:1 x\r\na=rtcp:5010\r\na=recvonly\r\na=rtpmap:8 PCMA/8000\r\n\
                a=rtpmap:100 telephone-event/8000\r\na=fmtp:100 0-15\r\na=ptime:20\r\n\
                m=video 0 RTP/AVP 96\r\nb=AS:1\r\n";
    let formats = [format(8, "PCMA", ""), format(100, "telephone-event", "0-15")];
    assert_eq!(answered(answer, &formats), whole(want));
    assert_eq!(answered(answer, &[]), None);
    assert_eq!(answered(answer, &[format(8, "PCMA", ""), format(8, "PCMU", "")]), None);
}

/// Hundreds of formats, each a hundred times, at the longest line the stack
/// takes: read once each, and no edit passes the bound a receiver holds a
/// description to.
#[test]
fn a_line_full_of_formats_is_read_once_each_and_never_grown_past_the_bound() {
    let full = |numbers: std::ops::RangeInclusive<u8>, len: usize| {
        let mut line = String::from("m=audio 5004 RTP/AVP");
        for number in numbers.cycle() {
            let format = format!(" {number}");
            if line.len() + format.len() > len {
                break;
            }
            line.push_str(&format);
        }
        format!("{line}\r\n")
    };
    let most = DescriptionBound::DEFAULT.line_bytes;
    let media = full(0..=126, most);
    assert_eq!(numbers(&media), (0..=126).collect::<Vec<u8>>());
    assert_eq!(added(&media, &[format(127, "X", "")]), None);
    assert!(added(&full(0..=126, most - 4), &[format(127, "X", "")]).is_some());
    let one_left = without(&media, &(1..=126).collect::<Vec<u8>>()).unwrap();
    assert!(one_left.ends_with("\r\nm=audio 5004 RTP/AVP 0\r\n"), "{one_left}");
    let lines = "a=x\r\n".repeat(DescriptionBound::DEFAULT.lines - 7);
    assert_eq!(
        added(&format!("m=audio 5004 RTP/AVP 0\r\n{lines}"), &[format(8, "PCMA", "")]),
        None
    );
}

/// An `rtpmap` that names a number and does not read binds it to nothing known,
/// its static assignment included.
#[test]
fn an_rtpmap_with_nothing_after_its_number_hides_the_static_assignment() {
    for rtpmap in ["0", "0 ", "0\t", "00 ?"] {
        let media = format!("m=audio 5004 RTP/AVP 0\r\na=rtpmap:{rtpmap}\r\n");
        assert_eq!(listed(&media), Some(vec![unnamed(0)]), "{rtpmap:?}");
    }
}

#[test]
fn a_space_or_a_tab_parts_a_number_from_what_is_said_of_it() {
    let want = Some(vec![format(97, "G722", "a=1; b=2")]);
    for gap in [" ", "\t", " \t "] {
        let media = format!(
            "m=audio 5004 RTP/AVP 97\r\na=rtpmap:{gap}97{gap}G722/8000{gap}\r\na=fmtp:97{gap}a=1; b=2\r\n"
        );
        assert_eq!(listed(&media), want, "{gap:?}");
    }
}

/// RFC 8866 §9: a name is a `token`, a clock and a channel count are digits.
#[test]
fn an_encoding_off_its_grammar_is_read_as_none_and_not_written() {
    for rtpmap in ["a(b/8000", "a:b/8000", "a\"b/8000", "X/+8000", "X/8000/+1", "X/8000/", "X/"] {
        let media = format!("m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 {rtpmap}\r\n");
        assert_eq!(listed(&media), Some(vec![unnamed(97)]), "{rtpmap:?}");
    }
    for name in ["a(b", "a:b", "a\"b"] {
        assert_eq!(added("m=audio 5004 RTP/AVP 0\r\n", &[format(97, name, "")]), None, "{name:?}");
    }
}

/// An edit with nothing to change holds its result to the bound as any other.
#[test]
fn a_description_past_the_bound_is_given_back_by_no_edit() {
    let lines = "a=x\r\n".repeat(DescriptionBound::DEFAULT.lines);
    let media = format!("m=audio 5004 RTP/AVP 0\r\n{lines}");
    assert_eq!((without(&media, &[40]), added(&media, &[])), (None, None));
}

/// The sources an author names are not those of a stream made in its place.
#[test]
fn an_answer_in_other_formats_names_no_source() {
    let answer =
        "m=audio 5004 RTP/AVP 9\r\na=ssrc:1 cname:x\r\na=SSRC-group:FID 1 2\r\na=ssrc-x:1\r\n";
    let want = "m=audio 5004 RTP/AVP 8\r\na=ssrc-x:1\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\n";
    assert_eq!(answered(answer, &[format(8, "PCMA", "")]), whole(want));
}

/// The first of each that reads, a fraction cut: RFC 8866 §6.4, §6.5.
#[test]
fn the_packet_times_are_the_anchored_streams() {
    let times = |lines: &str| {
        let media =
            format!("m=audio 5004 RTP/AVP 0\r\n{lines}m=audio 5006 RTP/AVP 0\r\na=ptime:90\r\n");
        let formats = audio_formats(&sdp(&media)).unwrap();
        (formats.ptime.map(NonZeroU16::get), formats.maxptime.map(NonZeroU16::get))
    };
    assert_eq!(times("a=ptime:20\r\na=maxptime:150\r\na=ptime:30\r\n"), (Some(20), Some(150)));
    assert_eq!(times("a=maxptime:0\r\na=PTIME:22.5 \r\na=maxptime:40\r\n"), (Some(22), Some(40)));
    assert_eq!(times("a=ptime:-1\r\na=maxptime:70000\r\n"), (None, None));
    assert_eq!(times("a=ptime:0.5\r\na=maxptime\r\n"), (None, None));
}

#[test]
fn attributes_are_left_out_by_name_in_the_anchored_stream_alone() {
    let media = "m=audio 5004 RTP/AVP  0\r\na=ssrc:1 cname:x\r\nb=AS:80\r\na=SSRC-group:FID 1 2\r\na=ssrc\r\n\
                 a=ssrc-x:1\r\nm=video 5008 RTP/AVP 96\r\na=ssrc:3 cname:x\r\n";
    let want = "m=audio 5004 RTP/AVP  0\r\nb=AS:80\r\na=ssrc-x:1\r\n\
                m=video 5008 RTP/AVP 96\r\na=ssrc:3 cname:x\r\n";
    let left = |media: &str| text(without_attributes(&sdp(media), &["ssrc", "ssrc-group"]));
    assert_eq!(left(media), whole(want));
    assert_eq!(left("m=audio 5004 udptl t38\r\n"), None);
}
