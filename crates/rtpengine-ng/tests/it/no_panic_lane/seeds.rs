//! The synthetic seeds the NG reply lane mutates: one datagram per reply a
//! port reads, laid out as rtpengine 26.3 writes it (a cookie, a space, one
//! dictionary), its values fictitious.

use rtpengine_ng::reply::{Count, Statistics, TagStatistics};

use super::case::Said;

/// What a seed's body reads as, beside its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// The relay port its description states.
    Port(u16),
    /// The call-ids its `calls` names.
    Names(Vec<String>),
    /// The statistics of its `tags`.
    Statistics(Statistics),
    /// No description, no names, no statistics.
    Nothing,
}

/// One seed: a stable name, its datagram, and what it reads as.
pub struct Seed {
    pub name: &'static str,
    pub wire: Vec<u8>,
    pub said: Said,
    pub value: Value,
}

fn s(text: &str) -> String {
    format!("{}:{text}", text.len())
}

fn seed(name: &'static str, cookie: &str, body: String, said: Said, value: Value) -> Seed {
    Seed { name, wire: format!("{cookie} {body}").into_bytes(), said, value }
}

fn ok() -> String {
    format!("{}{}", s("result"), s("ok"))
}

fn described(sdp: &str) -> String {
    format!("d{}{}{}e", s("sdp"), s(sdp), ok())
}

/// A stream of a tag as `query` and `delete` lay it out, at a local port
/// when `local` is given (a `query`'s).
fn stream(kind: &str, local: Option<u16>, stats: (u64, u64, u64), out: (u64, u64)) -> String {
    let local = local.map_or(String::new(), |port| {
        format!("{}i{port}e{}{}", s("local port"), s("local address"), s("198.51.100.7"))
    });
    format!(
        "d{local}{}d{}{}{}{}{}i17002ee{}i1700000010e{}l{}{}e{}d{}i{}e{}i{}e{}i{}ee{}d{}i{}e{}i0e{}i{}eee",
        s("endpoint"),
        s("family"),
        s("IPv4"),
        s("address"),
        s("203.0.113.61"),
        s("port"),
        s("last packet"),
        s("flags"),
        s(kind),
        s("strict source address"),
        s("stats"),
        s("packets"),
        stats.0,
        s("bytes"),
        stats.1,
        s("errors"),
        stats.2,
        s("stats_out"),
        s("packets"),
        out.0,
        s("errors"),
        s("bytes"),
        out.1,
    )
}

fn tag(name: &str, streams: &str) -> String {
    format!(
        "{}d{}{}{}ld{}i1e{}{}{}l{streams}eee{}lee",
        s(name),
        s("tag"),
        s(name),
        s("medias"),
        s("index"),
        s("type"),
        s("audio"),
        s("streams"),
        s("VSC"),
    )
}

fn statistics(local: bool) -> String {
    let port = |p: u16| local.then_some(p);
    let caller = tag(
        "caller",
        &format!(
            "{}{}",
            stream("RTP", port(41234), (19, 1919, 3), (29, 2929)),
            stream("RTCP", port(41235), (37, 3737, 0), (47, 4747))
        ),
    );
    let callee = tag("callee", &stream("RTP", port(43210), (53, 5353, 0), (83, 8383)));
    format!(
        "d{}i1700000000e{}d{}d{}i19e{}i1919eee{}d{caller}{callee}e{}d{}d{}i89e{}i8989e{}i3eee{}e",
        s("created"),
        s("SSRC"),
        s("7000001"),
        s("packets"),
        s("bytes"),
        s("tags"),
        s("totals"),
        s("RTP"),
        s("packets"),
        s("bytes"),
        s("errors"),
        ok(),
    )
}

fn carried() -> Statistics {
    Statistics {
        caller: Some(TagStatistics {
            received: Count { packets: 56, bytes: 5656 },
            sent: Count { packets: 76, bytes: 7676 },
            errors: 3,
            last_packet: Some(1_700_000_010),
        }),
        callee: Some(TagStatistics {
            received: Count { packets: 53, bytes: 5353 },
            sent: Count { packets: 83, bytes: 8383 },
            errors: 0,
            last_packet: Some(1_700_000_010),
        }),
    }
}

/// Every seed.
pub fn all() -> Vec<Seed> {
    let placeholder =
        "v=0\r\no=- 1234567 0 IN  \r\ns=\r\nt=0 0\r\nm=audio 41234 RTP/AVP 0 8 18\r\n\
                       c=IN IP4 0.0.0.0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\na=rtcp:41235\r\n";
    let stated = "v=0\r\no=- 1234567 1 IN IP4 198.51.100.7\r\ns=\r\nt=0 0\r\n\
                  m=audio 43210 RTP/AVP 0 8 18\r\nc=IN IP4 198.51.100.7\r\n\
                  a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\na=rtcp:43211\r\n";
    let secured = "v=0\r\no=- 1234567 0 IN  \r\ns=\r\nt=0 0\r\nm=audio 41234 RTP/SAVP 0\r\n\
                   c=IN IP4 0.0.0.0\r\n\
                   a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5QUJDREUwMTIzNDU2Nzg5QUJjZGVm\r\n";
    let webrtc = format!(
        "v=0\r\no=- 1234567 0 IN IP4 198.51.100.7\r\ns=-\r\nt=0 0\r\n\
         m=audio 41234 UDP/TLS/RTP/SAVPF 0 96\r\nc=IN IP4 198.51.100.7\r\na=sendonly\r\n\
         a=rtcp:41234\r\na=rtcp-mux\r\na=setup:actpass\r\na=fingerprint:sha-256 {}\r\n\
         a=tls-id:0123456789abcdef0123456789abcdef\r\na=ice-ufrag:fIcT\r\n\
         a=ice-pwd:fictitiousPassword4tests\r\n\
         a=candidate:one 1 UDP 2130706431 198.51.100.7 41234 typ host\r\n",
        ["1F"; 32].join(":")
    );
    let unknown =
        format!("d{}{}{}{}e", s("result"), s("error"), s("error-reason"), s("Unknown call-id"));
    vec![
        seed("offer", "n1.1f.1", described(placeholder), Said::Ok(None), Value::Port(41234)),
        seed("offer-secured", "n1.1f.c", described(secured), Said::Ok(None), Value::Port(41234)),
        seed("offer-webrtc", "n1.1f.e", described(&webrtc), Said::Ok(None), Value::Port(41234)),
        seed("answer", "n1.1f.2", described(stated), Said::Ok(None), Value::Port(43210)),
        seed(
            "unknown-call",
            "n1.1f.3",
            unknown,
            Said::Error("Unknown call-id".into()),
            Value::Nothing,
        ),
        seed(
            "delete-not-found",
            "n1.1f.4",
            format!("d{}{}{}e", s("warning"), s("Call-ID not found or tags didn't match"), ok()),
            Said::Ok(Some("Call-ID not found or tags didn't match".into())),
            Value::Nothing,
        ),
        seed("delete", "n1.1f.5", statistics(false), Said::Ok(None), Value::Statistics(carried())),
        seed("query", "n1.1f.6", statistics(true), Said::Ok(None), Value::Statistics(carried())),
        seed(
            "list",
            "n1.1f.7",
            format!("d{}l{}{}e{}e", s("calls"), s("example-1"), s("example-2"), ok()),
            Said::Ok(None),
            Value::Names(vec!["example-1".into(), "example-2".into()]),
        ),
        seed(
            "list-empty",
            "n1.1f.8",
            format!("d{}le{}e", s("calls"), ok()),
            Said::Ok(None),
            Value::Names(Vec::new()),
        ),
        seed(
            "load-limit",
            "n1.1f.9",
            format!(
                "d{}{}{}{}e",
                s("message"),
                s("Parallel session limit reached"),
                s("result"),
                s("load limit")
            ),
            Said::LoadLimit("Parallel session limit reached".into()),
            Value::Nothing,
        ),
        seed(
            "refused",
            "n1.1f.a",
            format!(
                "d{}{}{}{}e",
                s("result"),
                s("error"),
                s("error-reason"),
                s("Ran out of ports")
            ),
            Said::Error("Ran out of ports".into()),
            Value::Nothing,
        ),
        seed(
            "pong",
            "n1.1f.b",
            format!("d{}{}e", s("result"), s("pong")),
            Said::Pong,
            Value::Nothing,
        ),
    ]
}
