//! The answer a party states to an offer out of its own description (RFC 3264
//! §6): one `m=` line per offered stream, in the offer's order.
//!
//! A stream the party has a description of the same media type and transport
//! for, sharing a format with the offer, is accepted: the party's own section
//! of that type, its port moved two up per earlier offered stream of the type,
//! listing the party's formats the offer lists, each under the offer's payload
//! number (§6.1), the direction [`answer_direction`] gives. Every other line of
//! the section is carried byte for byte, an `rtpmap` or `fmtp` only for a
//! format kept. Every other stream, and one offered at port 0, is rejected:
//! port 0 with the offered transport and formats. The session-level lines are
//! the party's own. Where the offer lists every format of an accepted section
//! under the same number and asks no other direction, the section is the
//! party's own unchanged.

use sip_message::sdp_answer::answer_direction;
use sip_message::sdp_doc::{
    extract_direction, extract_rtpmaps, parse_sdp_body, MediaLine, SdpDirection, SdpDoc,
};

/// The answer to `offer` out of `own`, the party's description. `None` where
/// either does not read as a description.
pub(crate) fn answer(own: &str, offer: &[u8]) -> Option<String> {
    let offered = parse_sdp_body(offer)?;
    let mine = parse_sdp_body(own.as_bytes())?;
    let (head, sections) = split(own);
    let mut out = head.to_string();
    for (i, stream) in offered.media.iter().enumerate() {
        let earlier = offered.media[..i].iter().filter(|m| m.r#type == stream.r#type).count();
        let accepted = mine
            .media
            .iter()
            .zip(&sections)
            .find(|(m, _)| m.r#type == stream.r#type && m.transport == stream.transport)
            .filter(|_| stream.port != Some(0))
            .and_then(|(m, text)| {
                accept(&Party { doc: &mine, media: m, text }, &offered, stream, earlier)
            });
        out.push_str(&accepted.unwrap_or_else(|| rejected(stream)));
    }
    Some(out)
}

/// The party's own section of one media type: its parsed form and its text.
struct Party<'a> {
    doc: &'a SdpDoc,
    media: &'a MediaLine,
    text: &'a str,
}

/// `own`'s text up to its first `m=` line, and each media section's text.
pub(super) fn split(own: &str) -> (&str, Vec<&str>) {
    let starts: Vec<usize> = own
        .match_indices("m=")
        .map(|(at, _)| at)
        .filter(|&at| at == 0 || own[..at].ends_with('\n'))
        .collect();
    let head = &own[..starts.first().copied().unwrap_or(own.len())];
    let ends = starts.iter().skip(1).copied().chain([own.len()]);
    (head, starts.iter().zip(ends).map(|(&s, e)| &own[s..e]).collect())
}

/// `stream` rejected: port 0, its transport and formats as offered (§6).
fn rejected(stream: &MediaLine) -> String {
    format!("m={} 0 {} {}\r\n", stream.r#type, stream.transport, stream.formats.join(" "))
}

/// `party`'s section answering `stream`, the `earlier`-th offered stream of
/// its type; `None` where no format is common.
fn accept(party: &Party<'_>, offer: &SdpDoc, stream: &MediaLine, earlier: usize) -> Option<String> {
    let own_maps = extract_rtpmaps(party.media);
    let offered_maps = extract_rtpmaps(stream);
    let kept: Vec<(&str, &str)> = party
        .media
        .formats
        .iter()
        .filter_map(|f| {
            let codec = codec(f, &own_maps)?;
            let theirs = stream.formats.iter().find(|o| codec_matches(&codec, o, &offered_maps))?;
            Some((f.as_str(), theirs.as_str()))
        })
        .collect();
    if kept.is_empty() {
        return None;
    }
    let direction = answer_direction(
        extract_direction(party.doc, party.media),
        extract_direction(offer, stream),
    );
    let port = party.media.port.unwrap_or(0) + 2 * earlier as i64;
    let numbers: Vec<&str> = kept.iter().map(|(_, theirs)| *theirs).collect();
    let mut out =
        format!("m={} {port} {} {}\r\n", stream.r#type, stream.transport, numbers.join(" "));
    let mut stated = false;
    for line in party.text.split_inclusive('\n').skip(1) {
        let value = line.trim_end_matches(['\r', '\n']);
        if is_direction(value) {
            stated = true;
            out.push_str(&format!("a={}\r\n", direction.token()));
        } else if let Some(rest) = format_attribute(value) {
            let (number, tail) = rest.split_once(' ').unwrap_or((rest, ""));
            if let Some((_, theirs)) = kept.iter().find(|(mine, _)| *mine == number) {
                let name = &value[2..value.len() - rest.len()];
                out.push_str(&format!("a={name}{theirs} {tail}\r\n"));
            }
        } else {
            out.push_str(line);
        }
    }
    if !stated && direction != extract_direction(party.doc, party.media) {
        out.push_str(&format!("a={}\r\n", direction.token()));
    }
    Some(out)
}

/// `own` with each media section's direction mapped by `to`: its direction
/// line restated in place, or one added at the section's end where the
/// section states none and the direction changes. `own` as written where it
/// does not read as a description.
pub(crate) fn restated(own: &str, to: impl Fn(SdpDirection) -> SdpDirection) -> String {
    let Some(doc) = parse_sdp_body(own.as_bytes()) else { return own.to_string() };
    let (head, sections) = split(own);
    let mut out = head.to_string();
    for (media, text) in doc.media.iter().zip(sections) {
        let was = extract_direction(&doc, media);
        let now = to(was);
        let mut stated = false;
        for line in text.split_inclusive('\n') {
            if is_direction(line.trim_end_matches(['\r', '\n'])) {
                stated = true;
                out.push_str(&format!("a={}\r\n", now.token()));
            } else {
                out.push_str(line);
            }
        }
        if !stated && now != was {
            out.push_str(&format!("a={}\r\n", now.token()));
        }
    }
    out
}

/// `a=sendrecv`, `a=sendonly`, `a=recvonly` or `a=inactive`'s value.
fn is_direction(value: &str) -> bool {
    matches!(value, "a=sendrecv" | "a=sendonly" | "a=recvonly" | "a=inactive")
}

/// What follows `a=rtpmap:` or `a=fmtp:`.
fn format_attribute(value: &str) -> Option<&str> {
    value.strip_prefix("a=rtpmap:").or_else(|| value.strip_prefix("a=fmtp:"))
}

/// The codec payload number `format` names: its `rtpmap` encoding, else the
/// static assignment RFC 3551 §6 gives it, upper-cased. `None` for a dynamic
/// number with no `rtpmap`.
fn codec(format: &str, maps: &[(String, String)]) -> Option<String> {
    if let Some((_, encoding)) = maps.iter().find(|(n, _)| n == format) {
        return Some(encoding.to_ascii_uppercase());
    }
    let name = match format {
        "0" => "PCMU/8000",
        "3" => "GSM/8000",
        "4" => "G723/8000",
        "8" => "PCMA/8000",
        "9" => "G722/8000",
        "13" => "CN/8000",
        "18" => "G729/8000",
        _ => return None,
    };
    Some(name.to_string())
}

/// Whether the offered `format` names `codec`.
fn codec_matches(codec: &str, format: &str, maps: &[(String, String)]) -> bool {
    self::codec(format, maps).is_some_and(|c| c == codec)
}

#[cfg(test)]
mod tests;
