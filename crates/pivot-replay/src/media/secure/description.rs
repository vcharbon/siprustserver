//! A description as text: the profile and the `crypto` lines of its RTP
//! streams written, every other octet as it was.

/// What an RTP stream states in place of its own profile and `crypto` lines.
pub(super) struct Cover {
    pub(super) transport: String,
    /// Its `crypto` lines, each without its line ending; none on a stream on
    /// port 0.
    pub(super) cryptos: Vec<String>,
    /// Whether its port is 0: the stream refused (RFC 3264 §6).
    pub(super) refused: bool,
}

/// `transport` over SRTP (RFC 3711 §12, RFC 5124 §8); `None` for one that is
/// no RTP profile keyed by SDES.
pub(super) fn secured(transport: &str) -> Option<&'static str> {
    match transport.to_ascii_uppercase().as_str() {
        "RTP/AVP" | "RTP/SAVP" => Some("RTP/SAVP"),
        "RTP/AVPF" | "RTP/SAVPF" => Some("RTP/SAVPF"),
        _ => None,
    }
}

/// Whether `transport` is an RTP profile of SRTP keyed by SDES.
pub(in crate::media) fn is_secured(transport: &str) -> bool {
    secured(transport).is_some_and(|over| over.eq_ignore_ascii_case(transport))
}

/// `transport` over plain RTP; `None` for one that is no RTP profile keyed
/// by SDES.
pub(super) fn plain(transport: &str) -> Option<&'static str> {
    match secured(transport)? {
        "RTP/SAVP" => Some("RTP/AVP"),
        _ => Some("RTP/AVPF"),
    }
}

/// `sdp`, each stream as `cover` says for its place among the media lines
/// and its transport; one it says nothing of rides as written.
pub(super) fn covered(sdp: &str, mut cover: impl FnMut(usize, &str) -> Option<Cover>) -> String {
    let mut out = String::with_capacity(sdp.len());
    let mut streams = 0;
    let mut open: Option<(Cover, &str)> = None;
    for line in sdp.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        let ending = &line[text.len()..];
        if let Some((kind, port, transport, formats)) = media_fields(text) {
            close(&mut out, open.take());
            let index = streams;
            streams += 1;
            if let Some(cover) = cover(index, transport) {
                let live = port.split('/').next() != Some("0") && !cover.refused;
                let port = if cover.refused { "0" } else { port };
                let stated = &cover.transport;
                out.push_str(&format!("m={kind} {port} {stated}{formats}{ending}"));
                let cryptos = if live { cover.cryptos } else { Vec::new() };
                open = Some((Cover { cryptos, ..cover }, ending));
                continue;
            }
        } else if open.is_some() && is_crypto(text) {
            continue;
        }
        out.push_str(line);
    }
    close(&mut out, open);
    out
}

/// The `crypto` lines of the stream that ends here, under its line ending.
fn close(out: &mut String, stream: Option<(Cover, &str)>) {
    let Some((Cover { cryptos, .. }, ending)) = stream else { return };
    let ending = if ending.is_empty() { "\r\n" } else { ending };
    if !cryptos.is_empty() && !out.ends_with('\n') {
        out.push_str(ending);
    }
    for crypto in cryptos {
        out.push_str(&crypto);
        out.push_str(ending);
    }
}

/// The media type, the port field, the transport and what follows it of an
/// `m=` line (RFC 8866 §5.14).
fn media_fields(line: &str) -> Option<(&str, &str, &str, &str)> {
    let (kind, rest) = line.strip_prefix("m=")?.split_once(' ')?;
    let (port, rest) = rest.split_once(' ')?;
    let (transport, formats) = rest.split_at(rest.find(' ').unwrap_or(rest.len()));
    Some((kind, port, transport, formats))
}

fn is_crypto(line: &str) -> bool {
    line.get(..9).is_some_and(|name| name.eq_ignore_ascii_case("a=crypto:"))
}
