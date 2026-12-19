//! Each reply a port reads, written as rtpengine 26.3 lays it out: the
//! outcome, the relay port a description states, the names of a `list`,
//! the statistics of a `query` or a `delete`.

use rtpengine_ng::frame;
use rtpengine_ng::reply::{
    self, Count, Outcome, ReplyError, Statistics, TagStatistics, NOT_FOUND, UNKNOWN_CALL,
};

/// The reply `bencode` under a cookie, read from bytes kept to the test's
/// end.
fn read(bencode: &str) -> frame::Frame<'static> {
    let datagram: &'static [u8] =
        Box::leak(format!("c1 {bencode}").into_bytes().into_boxed_slice());
    frame::read(datagram).unwrap()
}

/// `text` as a bencode string.
fn s(text: &str) -> String {
    format!("{}:{text}", text.len())
}

/// A description as the relay answers a placeholder: an origin of empty
/// fields, an empty session name, the unspecified address.
const PLACEHOLDER_REPLY: &str =
    "v=0\r\no=- 1234567 0 IN  \r\ns=\r\nt=0 0\r\nm=audio 41234 RTP/AVP 0\r\n\
c=IN IP4 0.0.0.0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\na=rtcp:41235\r\n";

#[test]
fn an_opening_reply_states_its_relay_port_though_its_address_is_unspecified() {
    let reply = read(&format!("d{}{}{}{}e", s("sdp"), s(PLACEHOLDER_REPLY), s("result"), s("ok")));
    assert_eq!(reply::outcome(&reply.body), Ok(Outcome::Ok { warning: None }));
    assert_eq!(reply::granted_port(&reply.body), Ok(41234));
}

#[test]
fn a_reply_whose_description_states_no_audio_stream_grants_no_port() {
    let sdp = "v=0\r\no=- 1 0 IN IP4 198.51.100.7\r\ns=\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n";
    let reply = read(&format!("d{}{}{}{}e", s("sdp"), s(sdp), s("result"), s("ok")));
    assert_eq!(reply::granted_port(&reply.body), Err(ReplyError::NoStream));
    let none = read("d6:result2:oke");
    assert_eq!(reply::granted_port(&none.body), Err(ReplyError::Missing("sdp")));
}

#[test]
fn an_unknown_call_is_its_exact_error_reason() {
    let reply = read("d6:result5:error12:error-reason15:Unknown call-ide");
    assert_eq!(reply::outcome(&reply.body), Ok(Outcome::Error(UNKNOWN_CALL)));
}

#[test]
fn a_delete_of_a_call_not_held_is_a_warning_with_no_statistics() {
    let reply = read("d7:warning38:Call-ID not found or tags didn't match6:result2:oke");
    assert_eq!(reply::outcome(&reply.body), Ok(Outcome::Ok { warning: Some(NOT_FOUND) }));
    assert!(!reply::has_statistics(&reply.body));
}

#[test]
fn a_load_limit_is_its_message_and_a_pong_is_a_pong() {
    let reply = read("d6:result10:load limit7:message30:Parallel session limit reachede");
    assert_eq!(
        reply::outcome(&reply.body),
        Ok(Outcome::LoadLimit("Parallel session limit reached"))
    );
    assert_eq!(reply::outcome(&read("d6:result4:ponge").body), Ok(Outcome::Pong));
}

#[test]
fn a_result_the_protocol_does_not_state_or_of_the_wrong_type_is_refused() {
    let odd = read("d6:result5:maybee");
    assert_eq!(reply::outcome(&odd.body), Err(ReplyError::Result("maybe".to_owned())));
    assert_eq!(reply::outcome(&read("d6:resulti1ee").body), Err(ReplyError::Malformed("result")));
    assert_eq!(reply::outcome(&read("de").body), Err(ReplyError::Missing("result")));
}

#[test]
fn a_list_is_its_call_ids() {
    let reply = read("d5:callsl9:example-19:example-2e6:result2:oke");
    assert_eq!(reply::names(&reply.body), Ok(vec!["example-1".to_owned(), "example-2".to_owned()]));
    let empty = read("d5:callsle6:result2:oke");
    assert_eq!(reply::names(&empty.body), Ok(Vec::new()));
    let odd = read("d5:callsli1ee6:result2:oke");
    assert_eq!(reply::names(&odd.body), Err(ReplyError::Malformed("calls")));
}

/// A stream of a tag as `query` and `delete` lay it out.
fn stream(kind: &str, last: i64, stats: (i64, i64, i64), out: (i64, i64)) -> String {
    format!(
        "d{}d{}{}{}{}{}i9ee{}i{last}e{}l{}{}e{}d{}i{}e{}i{}e{}i{}ee{}d{}i{}e{}i{}e{}i0eee",
        s("endpoint"),
        s("address"),
        s("192.0.2.31"),
        s("family"),
        s("IPv4"),
        s("port"),
        s("last packet"),
        s("flags"),
        s(kind),
        s("strict source address"),
        s("stats"),
        s("bytes"),
        stats.1,
        s("errors"),
        stats.2,
        s("packets"),
        stats.0,
        s("stats_out"),
        s("bytes"),
        out.1,
        s("packets"),
        out.0,
        s("errors"),
    )
}

/// A tag of one audio media of an RTP and an RTCP stream.
fn tag(name: &str, rtp: &str, rtcp: &str) -> String {
    format!(
        "{}d{}{}{}ld{}i1e{}l{rtp}{rtcp}e{}{}ee{}lee",
        s(name),
        s("tag"),
        s(name),
        s("medias"),
        s("index"),
        s("streams"),
        s("type"),
        s("audio"),
        s("VSC"),
    )
}

#[test]
fn statistics_sum_each_tags_streams_its_received_from_stats_and_its_sent_from_stats_out() {
    let caller = tag(
        "caller",
        &stream("RTP", 1_700_000_010, (19, 1919, 5), (29, 2929)),
        &stream("RTCP", 1_700_000_011, (37, 3737, 0), (47, 4747)),
    );
    let callee = tag(
        "callee",
        &stream("RTP", 1_700_000_012, (53, 5353, 0), (83, 8383)),
        &stream("RTCP", 0, (79, 7979, 0), (71, 7171)),
    );
    let stranger = tag("stranger", &stream("RTP", 1, (99, 99, 0), (99, 99)), "");
    let body = format!(
        "d{}i1700000000e{}d{caller}{callee}{stranger}e{}{}e",
        s("created"),
        s("tags"),
        s("result"),
        s("ok")
    );
    let reply = read(&body);
    assert!(reply::has_statistics(&reply.body));
    assert_eq!(
        reply::statistics(&reply.body),
        Ok(Statistics {
            caller: Some(TagStatistics {
                received: Count { packets: 56, bytes: 5656 },
                sent: Count { packets: 76, bytes: 7676 },
                errors: 5,
                last_packet: Some(1_700_000_011),
            }),
            callee: Some(TagStatistics {
                received: Count { packets: 132, bytes: 13332 },
                sent: Count { packets: 154, bytes: 15554 },
                errors: 0,
                last_packet: Some(1_700_000_012),
            }),
        })
    );
}

#[test]
fn a_tag_without_media_carries_nothing_and_a_tag_absent_is_none() {
    let body = format!(
        "d{}d{}d{}{}ee{}{}e",
        s("tags"),
        s("caller"),
        s("tag"),
        s("caller"),
        s("result"),
        s("ok")
    );
    let reply = read(&body);
    assert_eq!(
        reply::statistics(&reply.body),
        Ok(Statistics { caller: Some(TagStatistics::default()), callee: None })
    );
}

#[test]
fn a_negative_count_is_refused() {
    let caller = tag("caller", &stream("RTP", 1, (-1, 0, 0), (0, 0)), "");
    let reply = read(&format!("d{}d{caller}e{}{}e", s("tags"), s("result"), s("ok")));
    assert_eq!(reply::statistics(&reply.body), Err(ReplyError::Malformed("stats")));
}

#[test]
fn a_whole_list_one_name_under_the_highest_limit_reads_with_a_warning_beside_it() {
    let names = usize::try_from(reply::LIST_LIMIT_MAX).unwrap() - 1;
    let calls: String = (0..names).map(|n| s(&format!("example-{n}"))).collect();
    let body = format!("d5:callsl{calls}e{}{}{}{}e", s("result"), s("ok"), s("warning"), s("w"));
    let datagram = format!("c1 {body}");
    let frame = frame::read(datagram.as_bytes()).unwrap();
    assert_eq!(reply::names(&frame.body).map(|names| names.len()), Ok(names));
    let more =
        format!("d5:callsl{}{calls}e{}{}{}{}e", s("x"), s("result"), s("ok"), s("warning"), s("w"));
    let refused = Err(frame::FrameError::Body(rtpengine_ng::bencode::DecodeError::TooManyItems));
    assert_eq!(frame::read(format!("c1 {more}").as_bytes()).map(|_| ()), refused);
}
