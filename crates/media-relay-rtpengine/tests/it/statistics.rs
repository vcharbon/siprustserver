//! The statistics of a `delete` or `query` reply, written as the relay
//! words them: a tag's streams, each with what the relay received from the
//! tag's party (`stats`) and sent to it (`stats_out`), and the relay's table
//! of the SSRCs it saw, which the port does not read.

use crate::relay::s;

/// Datagrams and their bytes.
pub type Count = (u64, u64);

/// One stream that received `received` from its party and sent `sent`.
pub fn stream(received: Count, sent: Count) -> String {
    format!(
        "d{}l{}e{}d{}i{}e{}i0e{}i{}ee{}d{}i{}e{}i0e{}i{}eee",
        s("flags"),
        s("RTP"),
        s("stats"),
        s("bytes"),
        received.1,
        s("errors"),
        s("packets"),
        received.0,
        s("stats_out"),
        s("bytes"),
        sent.1,
        s("errors"),
        s("packets"),
        sent.0,
    )
}

/// The tag `name` of one media holding `streams`.
pub fn tag(name: &str, streams: &[String]) -> String {
    format!("{}d{}ld{}l{}eeee", s(name), s("medias"), s("streams"), streams.concat())
}

/// The relay's table of `count` SSRCs, each entry as many values as the
/// relay states of one.
pub fn ssrc_table(count: u32) -> String {
    let entry = |ssrc: u32| {
        let fields: String = [
            "average MOS",
            "highest MOS",
            "lowest MOS",
            "packets",
            "bytes",
            "jitter",
            "packet loss",
        ]
        .iter()
        .map(|field| format!("{}i0e", s(field)))
        .collect();
        format!("{}d{fields}{}l{}i0ee{}i0ee", s(&ssrc.to_string()), s("MOS"), s("x"), s("cycles"))
    };
    let entries: String = (1..=count).map(entry).collect();
    format!("{}d{entries}e", s("SSRC"))
}

/// An `ok` reply of the tags `tags` and the dictionary entries `extra`.
pub fn reply(tags: &[String], extra: &str) -> String {
    format!("d{extra}{}d{}e{}{}e", s("tags"), tags.concat(), s("result"), s("ok"))
}
