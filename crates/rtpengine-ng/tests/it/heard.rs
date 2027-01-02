//! What a release reply lets be known of a side's RTP: its packets by SSRC apart
//! from its RTCP, when the last of it came, and what its party reported of the
//! media it was sent; each left out where the relay's figures do not settle it.

use rtpengine_ng::bencode::{Passed, Value};
use rtpengine_ng::heard::{heard, Heard, Reported, Source};
use rtpengine_ng::reply::{self, Count};

/// The second of the last offer or answer.
const SIGNALLED: i64 = 1_700_000_000;

fn s(text: &str) -> String {
    format!("{}:{text}", text.len())
}

fn i(number: i64) -> String {
    format!("i{number}e")
}

fn list(values: &[String]) -> String {
    format!("l{}e", values.concat())
}

fn dict(entries: &[(&str, String)]) -> String {
    let entries: String = entries.iter().map(|(key, value)| s(key) + value).collect();
    format!("d{entries}e")
}

/// A stream of the kind `flag` that took `packets` of 100 bytes, the last of its
/// seconds `after` the signalling.
fn stream(flag: &str, packets: i64, after: i64) -> String {
    let stats = dict(&[("packets", i(packets)), ("bytes", i(100 * packets)), ("errors", i(0))]);
    dict(&[
        ("last packet", i(SIGNALLED + after)),
        ("flags", list(&[s(flag), s("filled")])),
        ("stats", stats),
    ])
}

/// An SSRC that sent `packets` of 100 bytes, `more` beside.
fn ssrc(ssrc: i64, packets: i64, more: &[(&str, String)]) -> String {
    let own = [("SSRC", i(ssrc)), ("bytes", i(100 * packets)), ("packets", i(packets))];
    let fields: Vec<(&str, String)> = own.into_iter().chain(more.iter().cloned()).collect();
    dict(&fields)
}

/// What the relay keeps of an SSRC's quality: the average of `samples` reports, and
/// a history of `entries`.
fn quality(loss: i64, jitter: i64, samples: i64, entries: usize) -> [(&'static str, String); 5] {
    let one = |more: &[(&str, String)]| {
        let said = [("MOS", i(31)), ("jitter", i(jitter)), ("packet loss", i(loss))];
        dict(&said.iter().chain(more).cloned().collect::<Vec<_>>())
    };
    let history = list(&vec![one(&[("reported at", i(SIGNALLED))]); entries]);
    [
        ("cumulative loss", i(35)),
        ("average MOS", one(&[("samples", i(samples))])),
        ("lowest MOS", one(&[])),
        ("highest MOS", one(&[])),
        ("MOS progression", dict(&[("interval", i(0)), ("entries", history)])),
    ]
}

/// The release reply of a caller of one media, its `streams` and `ssrcs`, and a
/// callee of no media.
fn reply_of(streams: &[String], ssrcs: &[String]) -> String {
    let media = [("streams", list(streams)), ("ingress SSRCs", list(ssrcs))];
    let caller = dict(&[("tag", s("caller")), ("medias", list(&[dict(&media)]))]);
    let callee = dict(&[("tag", s("callee"))]);
    dict(&[
        ("last signal", i(SIGNALLED)),
        ("tags", dict(&[("caller", caller), ("callee", callee)])),
        ("result", s("ok")),
    ])
}

/// What the caller of `reply` was heard to send.
fn caller(reply: &str) -> Heard {
    let datagram = format!("c1 {reply}");
    let frame = reply::read_passing(datagram.as_bytes(), reply::NOT_READ).unwrap();
    let (caller, callee) = heard(&frame.body);
    assert_eq!(callee, Some(Heard::default()), "a tag of no media tells nothing");
    caller.unwrap()
}

fn rtp(sources: &[(u32, u64)]) -> Option<(Count, Vec<Source>)> {
    let packets = sources.iter().map(|(_, packets)| packets).sum();
    let sources = sources.iter().map(|&(ssrc, packets)| Source { ssrc, packets }).collect();
    Some((Count { packets, bytes: 100 * packets }, sources))
}

#[test]
fn the_rtp_is_what_the_ssrcs_sent_and_its_last_second_the_rtp_streams() {
    let streams = [stream("RTP", 50, 9), stream("RTCP", 7, 12)];
    let heard = caller(&reply_of(&streams, &[ssrc(1, 20, &[]), ssrc(4_294_967_295, 30, &[])]));
    let rtp = rtp(&[(1, 20), (u32::MAX, 30)]);
    assert_eq!(heard, Heard { rtp, last: Some(SIGNALLED + 9), reported: None });
}

/// RTCP on the RTP port is in its stream's packets and may be its last.
#[test]
fn rtcp_on_the_rtp_port_leaves_the_last_second_untold() {
    let heard = caller(&reply_of(&[stream("RTP", 52, 9)], &[ssrc(1, 50, &[])]));
    assert_eq!(heard, Heard { rtp: rtp(&[(1, 50)]), last: None, reported: None });
}

/// An offer or an answer sets the last second too, as the making of a stream does.
#[test]
fn a_last_second_that_may_be_the_signallings_is_untold() {
    let heard = caller(&reply_of(&[stream("RTP", 50, 0)], &[ssrc(1, 50, &[])]));
    assert_eq!(heard, Heard { rtp: rtp(&[(1, 50)]), last: None, reported: None });
    let silent = caller(&reply_of(&[stream("RTP", 0, 9), stream("RTCP", 3, 9)], &[]));
    assert_eq!(silent, Heard { rtp: rtp(&[]), last: None, reported: None }, "no RTP is 0");
}

/// The relay keeps 20 SSRCs, and may list none of media it did not read.
#[test]
fn ssrcs_that_may_not_be_all_tell_no_rtp() {
    let of = |count: i64| {
        let ssrcs: Vec<String> = (0..count).map(|n| ssrc(n, 2, &[])).collect();
        caller(&reply_of(&[stream("RTP", 2 * count, 9)], &ssrcs))
    };
    assert!(of(19).rtp.is_some());
    assert_eq!(of(20), Heard::default());
    assert_eq!(caller(&reply_of(&[stream("RTP", 50, 9)], &[])), Heard::default());
}

/// A stranger the relay refused has an SSRC listed, of no packet.
#[test]
fn an_ssrc_of_no_packet_is_no_source_of_the_party() {
    let ssrcs = [ssrc(1, 20, &[]), ssrc(901, 0, &[]), ssrc(902, 0, &[]), ssrc(2, 1, &[])];
    let heard = caller(&reply_of(&[stream("RTP", 21, 9)], &ssrcs));
    assert_eq!(heard.rtp, rtp(&[(1, 20), (2, 1)]));
}

#[test]
fn what_the_party_reported_is_the_mean_of_its_ssrcs_by_their_samples() {
    let ssrcs = [ssrc(1, 20, &quality(25, 20, 6, 3)), ssrc(2, 30, &quality(1, 8, 2, 3))];
    let heard = caller(&reply_of(&[stream("RTP", 50, 9)], &ssrcs));
    let reported = Some(Reported { loss_percent: 19, jitter_ms: 17, samples: 8 });
    assert_eq!(heard.reported, reported);
    let none = ssrc(1, 50, &quality(25, 20, 0, 0));
    assert_eq!(caller(&reply_of(&[stream("RTP", 50, 9)], &[none])).reported, None);
}

/// A figure of the wrong type or out of its range is not told; the others are.
#[test]
fn a_figure_that_does_not_read_fails_no_other() {
    let streams = [stream("RTP", 50, 9)];
    let quality = quality(25, 20, 6, 0);
    for odd in [ssrc(-1, 50, &quality), ssrc(1, -1, &quality), ssrc(1 << 32, 50, &quality)] {
        let heard = caller(&reply_of(&streams, &[odd]));
        let reported = Some(Reported { loss_percent: 25, jitter_ms: 20, samples: 6 });
        assert_eq!(heard, Heard { rtp: None, last: None, reported });
    }
    assert_eq!(caller(&reply_of(&[i(0)], &[ssrc(1, 50, &[])])), Heard::default());
}

/// Nineteen SSRCs of a full history each hold more values than a reply may.
#[test]
fn the_history_of_an_ssrc_counts_none_of_the_values_read() {
    let quality = quality(25, 20, 6, 20);
    let ssrcs: Vec<String> = (0..19).map(|n| ssrc(n, 2, &quality)).collect();
    let reply = format!("c1 {}", reply_of(&[stream("RTP", 38, 9)], &ssrcs));
    assert!(rtpengine_ng::frame::read(reply.as_bytes()).is_err(), "too many to read whole");
    let frame = reply::read_passing(reply.as_bytes(), reply::NOT_READ).unwrap();
    let (caller, _) = heard(&frame.body);
    assert_eq!(caller.unwrap().rtp.unwrap().1.len(), 19);
    let first = |key| {
        let tags = frame.body.get("tags")?.as_dict()?.get("caller")?.as_dict()?;
        let media = tags.get("medias")?.as_list()?.first()?.as_dict()?;
        media.get("ingress SSRCs")?.as_list()?.first()?.as_dict()?.get(key).cloned()
    };
    assert_eq!(first("MOS progression"), Some(Value::Passed(Passed::Dict)));
    assert_eq!(first("cumulative loss"), Some(Value::Int(35)));
}
