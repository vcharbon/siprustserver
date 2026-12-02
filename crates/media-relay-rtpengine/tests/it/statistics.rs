//! The statistics of a `delete` or `query` reply, laid out as rtpengine
//! 26.3.1.5 states them: the relay's table of the SSRCs it saw, which the
//! port does not read, and each tag's one audio media, its streams with what
//! the relay received from the tag's party (`stats`) and sent to it
//! (`stats_out`), and the SSRCs the media took in from its party and sent
//! out to it, one entry for each source. Every figure is made up.

use crate::relay::s;

/// Datagrams and their bytes.
pub type Count = (u64, u64);

/// The four fields of one SSRC's count, each 0.
fn ssrc_fields() -> String {
    ["bytes", "packets", "last RTP timestamp", "last RTP seq"]
        .iter()
        .map(|field| format!("{}i0e", s(field)))
        .collect()
}

/// One stream that received `received` from its party and sent `sent`.
pub fn stream(received: Count, sent: Count) -> String {
    let count = |count: Count| {
        format!("d{}i{}e{}i{}e{}i0ee", s("packets"), count.0, s("bytes"), count.1, s("errors"))
    };
    format!(
        "d{}d{}{}{}{}{}i17002ee{}i1600000123e{}i7000001e{}l{}e{}{}{}{}e",
        s("endpoint"),
        s("family"),
        s("IPv4"),
        s("address"),
        s("192.0.2.31"),
        s("port"),
        s("last packet"),
        s("SSRC"),
        s("flags"),
        s("RTP"),
        s("stats"),
        count(received),
        s("stats_out"),
        count(sent),
    )
}

/// The tag `name` of one audio media holding `streams`, no SSRC listed.
pub fn tag(name: &str, streams: &[String]) -> String {
    tag_of_sources(name, streams, &[], &[])
}

/// The tag `name` of one audio media holding `streams`, that took in the
/// SSRCs `ingress` from its party and sent `egress` out to it.
pub fn tag_of_sources(name: &str, streams: &[String], ingress: &[u64], egress: &[u64]) -> String {
    let listed = |ssrcs: &[u64]| -> String {
        ssrcs.iter().map(|ssrc| format!("d{}i{ssrc}e{}e", s("SSRC"), ssrc_fields())).collect()
    };
    format!(
        "{}d{}{}{}ld{}i1e{}{}{}l{}e{}l{}e{}l{}eee{}lee",
        s(name),
        s("tag"),
        s(name),
        s("medias"),
        s("index"),
        s("type"),
        s("audio"),
        s("streams"),
        streams.concat(),
        s("ingress SSRCs"),
        listed(ingress),
        s("egress SSRCs"),
        listed(egress),
        s("VSC"),
    )
}

/// An `ok` reply of the tags `tags`, the relay's table listing `table`.
pub fn reply(tags: &[String], table: &[u64]) -> String {
    let table: String =
        table.iter().map(|ssrc| format!("{}d{}e", s(&ssrc.to_string()), ssrc_fields())).collect();
    format!(
        "d{}i1600000123e{}d{table}e{}d{}e{}{}e",
        s("created"),
        s("SSRC"),
        s("tags"),
        tags.concat(),
        s("result"),
        s("ok")
    )
}
