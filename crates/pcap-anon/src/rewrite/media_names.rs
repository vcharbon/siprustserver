//! What a line of a session description names, by the place a value stands
//! at: a person or a machine among the counters of the media stack.
//!
//! - The value of a source attribute (`a=ssrc:<id> <attribute>:<value>`, RFC
//!   5576 §4.1) — the RTP canonical name, a label, a `msid`, one no RFC
//!   defines — but `previous-ssrc`, a source id, and `fmtp`, read as an
//!   `a=fmtp`.
//! - Each token of a `msid` (RFC 8830) and each stream of a `msid-semantic`.
//! - A media id (`a=mid`, RFC 5888) and a member of an `a=group`, where it
//!   holds a user part, a host name or a phone number's digits: `audio` and
//!   `0` name a stream of the description, no one.
//! - The value of an `a=fmtp` parameter no codec registers ([`REGISTERED`]),
//!   and a token that states none, where it holds a word or a phone number's
//!   digits.
//! - The host of a `c=` or an `o=` line, of an `a=candidate` and its related
//!   address, of an `a=rtcp`, where it is a name.
//! - The URI a key is fetched from (`k=uri:`, RFC 4566 §5.12), and what
//!   stands behind a key on its line ([`key_end`]).
//! - A line that opens on no `<type>=` (RFC 8866 §5), whole.

use std::ops::Range;

use crate::fake::names::vocabulary;
use crate::identities::names::dotted_name;
use crate::identities::BodyTypes;
use crate::identities::PHONE_WIDTH;
use crate::plan::MIN_KEY_WIDTH;
use crate::rewrite::addresses;

/// The `a=fmtp` parameters payload formats define, lowercase, whose value is
/// the codec's whatever it spells; the `sprop-` and `x-google-`
/// families by their lead ([`REGISTERED_LEADS`]).
#[rustfmt::skip]
const REGISTERED: &[&str] = &[
    "annexa", "annexb", "apt", "bitrate", "bpp", "br", "br-recv", "br-send", "bw", "bw-recv",
    "bw-send", "cbr", "cf", "cf-recv", "cf-send", "ch-aw-recv", "ch-recv", "ch-send",
    "channel-order", "channels", "cif", "cif16", "cif4", "cmr", "cn", "colorimetry", "complaw",
    "config", "configuration", "constantduration", "cpresent", "crc", "custom",
    "de-jitter-buffer-size", "deint-buf-cap", "delivery", "delivery-method", "depth",
    "did_sdid", "dtx", "dtx-recv", "emphasis", "evs-mode-switch", "exactframerate", "fec_order",
    "height", "hf-only", "ibr", "ibr-recv", "ibr-send", "ibw", "ibw-recv", "ibw-send",
    "in-band-parameter-sets", "indexdeltalength", "indexlength", "interlace", "interleaving",
    "interop-constraints", "interval", "level", "level-asymmetry-allowed", "level-id",
    "level-idx", "m", "max-br", "max-cll", "max-cpb", "max-dpb", "max-fps", "max-fr", "max-fs",
    "max-lps", "max-lsr", "max-ltr", "max-mbps", "max-n", "max-rcmd-nalu-size",
    "max-recv-height", "max-recv-level-id", "max-recv-width", "max-red", "max-smbps", "max-tc",
    "max-tr", "max-val", "max_esel", "max_n", "maxaveragebitrate", "maxbitrate", "maxbr",
    "maxdisplacement", "maxplaybackrate", "maxptime", "maxudp", "minptime", "mode",
    "mode-change-capability", "mode-change-neighbor", "mode-change-period", "mode-set",
    "mpeg4-simul", "mst-mode", "object", "octet-align", "packetization-mode", "par", "pm",
    "profile", "profile-compatibility-indicator", "profile-id", "profile-level-id",
    "profile-space", "ptime", "qcif", "range", "rate", "redundant-pic-cap", "repair-window",
    "robust-sorting", "rtx-time", "sampling", "sar-supported", "sar-understood", "sbr-enabled",
    "sizelength", "sqcif", "ssn", "stereo", "streamtype", "tcs", "telephone-event",
    "telephone-events", "tier", "tier-flag", "tp", "tx-mode", "usedtx", "useinbandfec",
    "variant", "vbr", "ver", "version", "volume", "vpid_code", "width",
];

/// The leads of the families of registered parameters.
const REGISTERED_LEADS: &[&str] = &["sprop-", "x-google-"];

/// The session parameters of an `a=crypto` line (RFC 4568 §6.3), by their
/// names.
const CRYPTO_PARAMETERS: &[&str] = &[
    "kdr",
    "unencrypted_srtp",
    "unencrypted_srtcp",
    "unauthenticated_srtp",
    "fec_order",
    "fec_key",
    "wsh",
    "inline",
];

/// Whether an `a=fmtp` parameter of this name is a codec's.
pub(crate) fn registered(name: &[u8]) -> bool {
    let name = lowercase(name);
    REGISTERED.contains(&name.as_str()) || REGISTERED_LEADS.iter().any(|l| name.starts_with(l))
}

/// Whether `value`, of the attribute `name`, says nothing but the words an RFC
/// registers for it: a media content (RFC 4796) or an ICE option (RFC 8445,
/// RFC 8840, RFC 6679).
pub(crate) fn registered_value(name: &str, value: &str) -> bool {
    let words: &[&str] = match name.to_ascii_lowercase().as_str() {
        "content" => &["slides", "speaker", "sl", "main", "alt"],
        "ice-options" => &["ice2", "trickle", "rtp+ecn"],
        _ => return false,
    };
    value.split([' ', ',']).all(|word| words.contains(&word.trim()))
}

/// Whether `token` is a list of event codes (`0-15,66,192-193`, RFC 4733
/// §2.4.1).
pub(crate) fn event_codes(token: &[u8]) -> bool {
    let code = |b: &[u8]| (1..=3).contains(&b.len()) && b.iter().all(u8::is_ascii_digit);
    token.split(|b| *b == b',').all(|range| {
        let ends: Vec<&[u8]> = range.split(|b| *b == b'-').collect();
        range.is_empty() || (ends.len() <= 2 && ends.iter().all(|end| code(end)))
    })
}

/// Where the key ends that `line`, one line of a description, states: a key,
/// a credential or a digest of one (RFC 4568, RFC 8839 §5.4, RFC 8122, RFC
/// 4566 §5.12), its attribute's own tokens alone. `None` for a line that
/// states none; a key stated as the URI to fetch it from is none.
pub(crate) fn key_end(line: &[u8]) -> Option<usize> {
    if let Some(key) = line.strip_prefix(b"k=") {
        let uri = key.get(..4).is_some_and(|method| method.eq_ignore_ascii_case(b"uri:"));
        let end = tokens(line, 2..line.len()).first().map_or(line.len(), |t| t.end);
        return (!uri).then_some(end);
    }
    let (name, value) = attribute(line)?;
    let stated = tokens(line, value.clone());
    let own = match name.as_str() {
        "ice-ufrag" | "ice-pwd" => 1,
        "fingerprint" => 2,
        "crypto" => {
            let session = |t: &&Range<usize>| {
                let text = &line[(*t).clone()];
                let name = text.split(|b| matches!(b, b'=' | b':')).next().unwrap_or_default();
                CRYPTO_PARAMETERS.contains(&lowercase(name).as_str())
            };
            3 + stated.iter().skip(3).take_while(session).count()
        }
        _ => return None,
    };
    Some(stated.iter().take(own).next_back().map_or(value.start, |t| t.end))
}

/// Every span of `line`, one line of a description, that names a person or a
/// machine (module doc), in order.
pub(crate) fn named(line: &[u8]) -> Vec<Range<usize>> {
    if let Some(end) = key_end(line) {
        return naming(line, trimmed(line, end..line.len()));
    }
    if !matches!(line, [kind, b'=', ..] if kind.is_ascii_lowercase()) {
        return naming(line, trimmed(line, 0..line.len()));
    }
    let host = |at: Option<Range<usize>>| at.filter(|at| host_name(&line[at.clone()]));
    match line.get(..2) {
        Some(b"k=") => return naming(line, 2 + "uri:".len()..line.len()),
        Some(b"c=") => {
            return host(tokens(line, 2..line.len()).into_iter().nth(2)).into_iter().collect()
        }
        Some(b"o=") => {
            let last = tokens(line, 2..line.len()).into_iter().skip(5).last();
            return host(last).into_iter().collect();
        }
        _ => {}
    }
    let Some((name, value)) = attribute(line) else { return Vec::new() };
    let stated = tokens(line, value.clone());
    let member = |span: &Range<usize>| names_someone(&line[span.clone()]);
    match name.as_str() {
        "msid" => stated,
        "msid-semantic" => stated.into_iter().skip(1).collect(),
        "mid" => stated.into_iter().filter(member).collect(),
        "group" => stated.into_iter().skip(1).filter(member).collect(),
        "candidate" => {
            let related = stated
                .windows(2)
                .skip(6)
                .find(|pair| line[pair[0].clone()].eq_ignore_ascii_case(b"raddr"));
            let related = related.map(|pair| pair[1].clone());
            [host(stated.get(4).cloned()), host(related)].into_iter().flatten().collect()
        }
        "remote-candidates" => {
            stated.into_iter().skip(1).step_by(3).filter_map(|at| host(Some(at))).collect()
        }
        "rtcp" => host(stated.into_iter().nth(3)).into_iter().collect(),
        "fmtp" => parameters(line, value).flat_map(|p| naming(line, p)).collect(),
        "ssrc" => match source_attribute(line, value) {
            Some((name, _)) if name == "previous-ssrc" => Vec::new(),
            Some((name, value)) if name == "msid" => tokens(line, value),
            Some((name, value)) if name == "fmtp" => {
                parameters(line, value).flat_map(|p| naming(line, p)).collect()
            }
            Some((_, value)) => std::iter::once(value).filter(|v| !v.is_empty()).collect(),
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Whether `line[at]` stands in what the line names ([`named`]), read off the
/// one parameter it stands in where the line states a format.
pub(crate) fn names_at(line: &[u8], at: usize) -> bool {
    let (from, to) = match attribute(line) {
        Some((name, value)) if name == "fmtp" => {
            let Some(format) = tokens(line, value).into_iter().next().filter(|f| f.end <= at)
            else {
                return false;
            };
            let bound = |b: &u8| *b == b';';
            let from = line[format.end..at].iter().rposition(bound);
            let to = line[at..].iter().position(bound).map_or(line.len(), |p| at + p);
            (from.map_or(format.end, |p| format.end + p + 1), to)
        }
        _ => return named(line).iter().any(|name| name.contains(&at)),
    };
    segment_parameters(line, from..to)
        .into_iter()
        .flat_map(|p| naming(line, p))
        .any(|name| name.contains(&at))
}

/// Every span the descriptions of `raw` name, in order.
pub(crate) fn spans(raw: &[u8], types: &BodyTypes) -> Vec<Range<usize>> {
    let in_line = |(at, line): (usize, &[u8])| {
        named(line).into_iter().map(|s| at + s.start..at + s.end).collect::<Vec<_>>()
    };
    let parts = crate::identities::body_parts(raw).into_iter().filter(|part| {
        part.media_type == "application/sdp"
            && crate::identities::bodies::understood(part, raw, types)
    });
    parts.flat_map(|part| lines(raw, part.start..part.end)).flat_map(in_line).collect()
}

/// Every line of the description `raw[body]` with where it starts, its line
/// break left out.
pub(crate) fn lines(raw: &[u8], body: Range<usize>) -> Vec<(usize, &[u8])> {
    let mut at = body.start;
    let mut out = Vec::new();
    for line in raw[body].split(|b| *b == b'\n') {
        out.push((at, line.strip_suffix(b"\r").unwrap_or(line)));
        at += line.len() + 1;
    }
    out
}

/// One number a named value writes: as written from its first digit to its
/// last, and its digits alone.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Number {
    pub(crate) written: String,
    pub(crate) digits: String,
}

/// The numbers `value` writes, in digits, visual separators (RFC 3966
/// §5.1.1), blanks and escapes, no letter touching them and no address among
/// them: [`PHONE_WIDTH`] digits or more, [`MIN_KEY_WIDTH`] where they are the
/// user part of a URI or of a `user@host`.
pub(crate) fn numbers(value: &[u8]) -> Vec<Number> {
    let literals = addresses::literals(value);
    let spelt = spelt(value);
    let part = |&(b, at): &(u8, usize)| {
        let literal = literals.iter().any(|&(start, end)| start <= at && at < end);
        !literal && (b.is_ascii_digit() || b"+-.() ".contains(&b))
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < spelt.len() {
        if !part(&spelt[i]) {
            i += 1;
            continue;
        }
        let run_end = i + spelt[i..].iter().take_while(|s| part(s)).count();
        let run = &spelt[i..run_end];
        let (before, after) = (i.checked_sub(1).map(|p| spelt[p].0), spelt.get(run_end));
        i = run_end;
        let digit = |(b, _): &(u8, usize)| b.is_ascii_digit();
        let (Some(first), Some(last)) = (run.iter().position(digit), run.iter().rposition(digit))
        else {
            continue;
        };
        let letter = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || b >= 0x80);
        let user = after.is_some_and(|(b, _)| *b == b'@') || opens_user(value, run[first].1);
        let digits: String = run.iter().filter(|s| digit(s)).map(|(b, _)| char::from(*b)).collect();
        let width = if user { MIN_KEY_WIDTH } else { PHONE_WIDTH };
        if letter(before) || letter(after.map(|(b, _)| *b)) || digits.len() < width {
            continue;
        }
        let at = run[first].1..spelt.get(i - run.len() + last + 1).map_or(value.len(), |s| s.1);
        out.push(Number { written: String::from_utf8_lossy(&value[at]).into_owned(), digits });
    }
    out
}

/// Whether a `tel:`, `sip:` or `sips:` scheme opens right before `value[at]`,
/// a `+` aside.
fn opens_user(value: &[u8], at: usize) -> bool {
    let before = String::from_utf8_lossy(&value[..at]).to_ascii_lowercase();
    let before = before.strip_suffix('+').or_else(|| before.strip_suffix("%2b")).unwrap_or(&before);
    ["tel:", "sip:", "sips:"].iter().any(|scheme| before.ends_with(scheme))
}

/// Each byte of `value` once its percent escapes are decoded, with where it
/// is written.
fn spelt(value: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        let hex = value.get(i + 1..i + 3).filter(|_| value[i] == b'%');
        let byte = hex
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        out.push((byte.unwrap_or(value[i]), i));
        i += if byte.is_some() { 3 } else { 1 };
    }
    out
}

/// `span` of `line` where it holds a word that is no vocabulary or a number.
fn naming(line: &[u8], span: Range<usize>) -> Vec<Range<usize>> {
    let value = &line[span.clone()];
    let decoded: Vec<u8> = spelt(value).into_iter().map(|(b, _)| b).collect();
    let words = decoded.split(|b| !(b.is_ascii_alphanumeric() || *b >= 0x80));
    let names = |word: &[u8]| {
        word.iter().any(|b| !b.is_ascii_digit()) && !vocabulary(&String::from_utf8_lossy(word))
    };
    let wide = |word: &[u8]| word.len() >= PHONE_WIDTH;
    let named =
        words.into_iter().any(|word| names(word) || wide(word)) || !numbers(value).is_empty();
    named.then_some(span).into_iter().collect()
}

/// The values of an `a=fmtp` value that no codec registers: behind the format
/// it opens on, each parameter between `;`.
fn parameters(line: &[u8], value: Range<usize>) -> impl Iterator<Item = Range<usize>> + '_ {
    let format = tokens(line, value.clone()).into_iter().next().map_or(value.end, |f| f.end);
    split(line, format..value.end, |b| b == b';')
        .into_iter()
        .flat_map(|segment| segment_parameters(line, segment))
}

/// The values of one `;` segment that no codec registers. Blanks separate
/// its parameters where the next one states a name (`CIF=1 QCIF=2`), and
/// stand in the value otherwise; a list goes on behind a `,`. A token that
/// states no name belongs to the codec's value (`codec`) or to the value last
/// pushed (`open`) ahead of it.
fn segment_parameters(line: &[u8], segment: Range<usize>) -> Vec<Range<usize>> {
    let mut out: Vec<Range<usize>> = Vec::new();
    let (mut codec, mut open) = (false, false);
    let mut before: Option<Range<usize>> = None;
    for token in tokens(line, segment) {
        let text = &line[token.clone()];
        let equals = text.iter().position(|b| *b == b'=');
        let padding = equals.is_some_and(|p| text[p..].iter().all(|b| *b == b'='));
        match equals.filter(|p| *p == 0 || !padding || p + 1 == text.len()) {
            Some(0) if before.is_some() => {
                let name = before.clone().expect("checked");
                codec = registered(&line[name.clone()]);
                out.retain(|value| *value != name);
                open = !codec;
                if open {
                    out.push(token.start + 1..token.end);
                }
            }
            Some(p) if p > 0 && !(codec && goes_on(line, before.as_ref())) => {
                codec = registered(&text[..p]);
                open = !codec;
                if open {
                    out.push(token.start + p + 1..token.end);
                }
            }
            _ if codec && goes_on(line, before.as_ref()) => {}
            _ if open => {
                let last = out.last_mut().expect("an open value was pushed");
                last.end = token.end;
            }
            _ => {
                codec = registered(text);
                if !codec && !event_codes(text) {
                    out.push(token.clone());
                }
            }
        }
        before = Some(token);
    }
    out.into_iter().map(|value| trimmed(line, value)).filter(|value| !value.is_empty()).collect()
}

/// Whether the value that ends with the token `before` goes on behind it.
fn goes_on(line: &[u8], before: Option<&Range<usize>>) -> bool {
    before.is_some_and(|t| matches!(line[t.end - 1], b',' | b'='))
}

/// The name, lowercase, and the value of the attribute `line` states
/// (`a=<name>:<value>`, RFC 8866 §5.13).
fn attribute(line: &[u8]) -> Option<(String, Range<usize>)> {
    let rest = line.strip_prefix(b"a=")?;
    let colon = rest.iter().position(|b| *b == b':')?;
    Some((lowercase(rest[..colon].trim_ascii()), 2 + colon + 1..line.len()))
}

/// The name, lowercase, and the value of the source attribute an `a=ssrc`
/// value states behind its source id (RFC 5576 §4.1).
fn source_attribute(line: &[u8], value: Range<usize>) -> Option<(String, Range<usize>)> {
    let id = tokens(line, value.clone()).into_iter().next()?;
    let colon = id.end + line[id.end..value.end].iter().position(|b| *b == b':')?;
    let stated = trimmed(line, colon + 1..value.end);
    Some((lowercase(line[id.end..colon].trim_ascii()), stated))
}

/// Whether `token` is a URI scheme a name may open on.
pub(crate) fn scheme(token: &str) -> bool {
    ["sip", "sips", "tel", "mailto", "xmpp", "im", "pres"]
        .iter()
        .any(|scheme| scheme.eq_ignore_ascii_case(token))
}

/// Whether the host of a line is a name: it holds a letter and is no IPv6
/// address.
fn host_name(host: &[u8]) -> bool {
    host.iter().any(|b| b.is_ascii_alphabetic() || *b >= 0x80) && !host.contains(&b':')
}

/// Whether a media id or a group member names more than a stream of its
/// description.
fn names_someone(tag: &[u8]) -> bool {
    let tag: Vec<u8> = spelt(tag).into_iter().map(|(b, _)| b).collect();
    let digits = tag.split(|b| !b.is_ascii_digit()).any(|run| run.len() >= PHONE_WIDTH);
    digits || tag.contains(&b'@') || dotted_name(&String::from_utf8_lossy(&tag))
}

fn lowercase(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_ascii_lowercase()
}

/// The blank-separated tokens of `line[within]`.
fn tokens(line: &[u8], within: Range<usize>) -> Vec<Range<usize>> {
    split(line, within, |b| b.is_ascii_whitespace())
}

/// The non-empty pieces of `line[within]` between its separators.
fn split(line: &[u8], within: Range<usize>, separator: impl Fn(u8) -> bool) -> Vec<Range<usize>> {
    let mut at = within.start;
    let mut out = Vec::new();
    for piece in line[within].split(|b| separator(*b)) {
        if !piece.is_empty() {
            out.push(at..at + piece.len());
        }
        at += piece.len() + 1;
    }
    out
}

/// `span` of `line` without its leading and trailing blanks.
fn trimmed(line: &[u8], span: Range<usize>) -> Range<usize> {
    let text = &line[span.clone()];
    let start = span.start + (text.len() - text.trim_ascii_start().len());
    start..(span.end - (text.len() - text.trim_ascii_end().len())).max(start)
}

#[cfg(test)]
mod tests;
