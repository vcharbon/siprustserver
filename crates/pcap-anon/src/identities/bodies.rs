//! What a datagram's body carries, read through the `sip-message` seam: every
//! part's media type, the byte span of its content and of each of its entity
//! header values within the datagram — one part for a single body, each MIME
//! part of a multipart one, nested ones part by part. The anonymiser understands some media types
//! ([`understood`]), and those the deployment states ([`BodyTypes`]); it
//! redacts every other part whole. From an understood part harvest reads its
//! entity headers as a message's, an SDP part's free-form fields and its
//! attributes the media stack does not define, a sipfrag's header fields,
//! the data of a control document and the digit runs of a digit-run body.

use std::ops::Range;

use bytes::Bytes;
use sip_message::header::{host_of, MediaType};
use sip_message::multipart::{Multipart, MultipartRefusal, Part, SingleField};
use sip_message::sdp_text::{attributes, text_fields, Attribute};
use sip_message::{sipfrag, sniff, HeaderName, SipHeader, SipMessage, SipStr};

use super::body_types::{BodyReading, BodyTypes};
use super::Harvested;
use crate::rewrite::fields::MEDIA_ATTRIBUTES;

/// One body part: its media type (`type/subtype`, lowercase, parameters
/// left out), where its content sits in the datagram, every entity header
/// of a MIME part with where its value sits, and whether it states a coding
/// the anonymiser does not decode (a `Content-Encoding` other than
/// `identity`, a `Content-Transfer-Encoding` other than `7bit`, `8bit` or
/// `binary`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyPart {
    pub media_type: String,
    pub start: usize,
    pub end: usize,
    pub headers: Vec<(String, Range<usize>)>,
    pub coded: bool,
}

/// Whether a body or part stating the `Content-Encoding` values
/// `content_codings` and the `Content-Transfer-Encoding` `transfer` is coded:
/// a content coding other than `identity`, a transfer encoding other than
/// `7bit`, `8bit` or `binary`. Its content is then data the anonymiser does
/// not decode.
fn is_coded<'a>(
    content_codings: impl IntoIterator<Item = &'a str>,
    transfer: Option<&str>,
) -> bool {
    let mut codings = content_codings.into_iter().flat_map(|value| value.split(','));
    let content =
        codings.any(|c| !c.trim().is_empty() && !c.trim().eq_ignore_ascii_case("identity"));
    let identity = ["7bit", "8bit", "binary"];
    content || transfer.is_some_and(|t| !identity.iter().any(|i| t.trim().eq_ignore_ascii_case(i)))
}

/// Whether the body of `msg` is coded ([`is_coded`]), by its message head.
fn body_coded(msg: &SipMessage) -> bool {
    let named = |wanted: HeaderName| {
        msg.headers()
            .iter()
            .filter(move |h| HeaderName::from(h.name.as_str()) == wanted)
            .map(|h| h.value.as_str())
    };
    is_coded(named(HeaderName::ContentEncoding), named(HeaderName::ContentTransferEncoding).next())
}

/// The control documents an RFC defines, whose data harvest reads
/// ([`crate::xml`]): MSCML (RFC 5022) and emergency call control (RFC 8876).
const CONTROL: &[&str] =
    &["application/mediaservercontrol+xml", "application/emergencycalldata.control+xml"];

/// The media types every SIP stack carries, understood whatever the network:
/// SDP (RFC 4566), a sipfrag (RFC 3420), and DTMF over INFO —
/// `application/dtmf-relay` and `application/dtmf`, which no RFC registers
/// but SIP stacks send alike (`Signal=`, `Duration=`): a key and a duration,
/// never free text, so no profile has to state them.
const BUILT_IN: &[&str] =
    &["application/sdp", "message/sipfrag", "application/dtmf-relay", "application/dtmf"];

/// Whether the anonymiser reads `media_type` (`type/subtype`, lowercase)
/// itself, so no profile states it.
pub fn reads_itself(media_type: &str) -> bool {
    BUILT_IN.contains(&media_type) || CONTROL.contains(&media_type)
}

/// How a part of `media_type` (`type/subtype`, lowercase) is read beyond the
/// media types every SIP stack knows: a control document of [`CONTROL`], or
/// a type the deployment states.
fn reading(media_type: &str, types: &BodyTypes) -> Option<BodyReading> {
    if CONTROL.contains(&media_type) {
        return Some(BodyReading::Control);
    }
    types.reading(media_type)
}

/// Whether a part's media type (`type/subtype`, lowercase) is a control
/// document's, whose protocol attributes hold protocol text.
pub fn is_control(media_type: &str, types: &BodyTypes) -> bool {
    reading(media_type, types) == Some(BodyReading::Control)
}

/// Whether the anonymiser understands a body part that is not coded
/// ([`BodyPart::coded`]): a type of `BUILT_IN`, a control document that reads as an
/// XML document ([`crate::xml::is_document`]), and a digit-run body written
/// as text — a binary one is encoded data it does not read.
pub fn understood(part: &BodyPart, raw: &[u8], types: &BodyTypes) -> bool {
    if part.coded {
        return false;
    }
    let content = &raw[part.start..part.end];
    let text =
        || content.iter().all(|b| (0x20..0x7f).contains(b) || matches!(b, b'\r' | b'\n' | b'\t'));
    if BUILT_IN.contains(&part.media_type.as_str()) {
        return true;
    }
    match reading(&part.media_type, types) {
        Some(BodyReading::Control) => control_document(content),
        Some(BodyReading::DigitRuns) => text(),
        None => false,
    }
}

/// Whether a control part's content reads as an XML document, whose every
/// byte is markup or data the reader returns.
pub fn control_document(content: &[u8]) -> bool {
    std::str::from_utf8(content).is_ok_and(crate::xml::is_document)
}

/// `type/subtype` of a media type, lowercase.
fn media_of(content_type: &str) -> String {
    content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

/// A datagram's non-empty body as its `Content-Type` frames it: where it
/// starts in the datagram, its media type, and, under `multipart/…`, the body
/// read ([`Multipart::read`]).
struct Framed {
    base: usize,
    media: Option<MediaType>,
    read: Option<Result<Multipart, MultipartRefusal>>,
}

/// The body of a parsed datagram, `raw` being its bytes; `None` for no body.
fn framed(msg: &SipMessage, raw: &[u8]) -> Option<Framed> {
    let body = sniff::body(raw).filter(|b| !b.is_empty())?;
    let base = raw.len() - body.len();
    let media = msg.header::<MediaType>().and_then(Result::ok);
    let read = media
        .as_ref()
        .filter(|m| m.is_multipart())
        .map(|m| Multipart::read(m, &Bytes::copy_from_slice(body)));
    Some(Framed { base, media, read })
}

/// Every body part of a parsed datagram, `raw` being its bytes: each part of
/// a multipart body that reads, a nested multipart part as its head (its
/// content empty) followed by its own parts, at every level; otherwise the
/// whole body as one part of the type it states (none when it states none),
/// so a multipart body that does not read is one part of its container type,
/// understood by no reader.
pub(super) fn parts_of(msg: &SipMessage, raw: &[u8]) -> Vec<BodyPart> {
    let Some(Framed { base, media, read }) = framed(msg, raw) else { return Vec::new() };
    if let Some(Ok(read)) = read {
        let mut parts = Vec::new();
        flatten_into(base, &read, &mut parts);
        return parts;
    }
    let media_type = media.map(|m| media_of(m.token())).unwrap_or_default();
    let coded = body_coded(msg);
    vec![BodyPart { media_type, start: base, end: raw.len(), headers: Vec::new(), coded }]
}

/// Each part of `read`, a body starting at `base` of its datagram, pushed
/// onto `out` in wire order: a nested multipart one as its head, then its
/// parts.
fn flatten_into(base: usize, read: &Multipart, out: &mut Vec<BodyPart>) {
    for part in read.parts() {
        out.push(part_at(base, part));
        if let Some(nested) = part.nested() {
            flatten_into(base, nested, out);
        }
    }
}

/// `part` of a body starting at `base` of its datagram, its spans the
/// datagram's; the content of a nested multipart part is empty, its parts
/// and what lies outside them being read on their own.
fn part_at(base: usize, part: &Part) -> BodyPart {
    let shift = |span: Range<usize>| base + span.start..base + span.end;
    let range = part.range();
    let content =
        if part.nested().is_some() { shift(range.start..range.start) } else { shift(range) };
    BodyPart {
        media_type: media_of(part.media().token()),
        start: content.start,
        end: content.end,
        headers: part
            .head()
            .fields()
            .iter()
            .map(|f| (f.name().to_string(), shift(f.span())))
            .collect(),
        coded: is_coded(
            part.head().values("Content-Encoding"),
            part.head().get(SingleField::ContentTransferEncoding),
        ),
    }
}

/// The byte ranges of a parsed datagram's multipart body, `raw` being its
/// bytes, that no part and no delimiter line covers: the preamble and what
/// follows the close delimiter ([`Multipart::epilogue`]) of the body and of
/// every nested multipart part, or the whole body when it does not read.
/// Nothing for a single body.
pub(super) fn outside_parts_of(msg: &SipMessage, raw: &[u8]) -> Vec<Range<usize>> {
    let Some(Framed { base, read: Some(read), .. }) = framed(msg, raw) else { return Vec::new() };
    let Ok(read) = read else { return std::iter::once(base..raw.len()).collect() };
    let mut spans = Vec::new();
    outside_into(&read, &mut spans);
    spans.into_iter().filter(|r| !r.is_empty()).map(|r| base + r.start..base + r.end).collect()
}

/// The preamble and epilogue of `read` and of every nested multipart part,
/// pushed onto `out` in wire order.
fn outside_into(read: &Multipart, out: &mut Vec<Range<usize>>) {
    out.push(read.preamble());
    for nested in read.parts().iter().filter_map(Part::nested) {
        outside_into(nested, out);
    }
    out.push(read.epilogue());
}

/// Harvest the names and numbers the understood parts of `msg` carry, and
/// the domain of the `Content-ID` of every other part, which the rewrite
/// keeps for the passes to map.
pub(super) fn harvest(msg: &SipMessage, raw: &[u8], types: &BodyTypes, out: &mut Harvested) {
    for part in parts_of(msg, raw) {
        let understood = understood(&part, raw, types);
        let headers: Vec<SipHeader> = part
            .headers
            .iter()
            .filter(|(name, _)| mime_field(name, understood))
            .map(|(name, span)| SipHeader {
                name: SipStr::owned(name),
                value: SipStr::owned(&String::from_utf8_lossy(&raw[span.clone()])),
            })
            .collect();
        if !understood {
            super::names::harvest(&headers, &mut out.names);
            continue;
        }
        super::harvest_headers(&headers, out);
        let bytes = &raw[part.start..part.end];
        match part.media_type.as_str() {
            "application/sdp" => sdp(bytes, out),
            // A status line's reason phrase is protocol text, never read.
            "message/sipfrag" => super::harvest_headers(&sipfrag::header_fields(bytes), out),
            media => match reading(media, types) {
                Some(BodyReading::DigitRuns) => out.numbers.extend(digit_runs(bytes)),
                Some(BodyReading::Control) => control(bytes, out),
                None => {}
            },
        }
    }
}

/// Whether a part head field is read for identities: never a one-letter
/// name, which MIME defines none of (it has no compact forms) and the
/// rewrite redacts, and in a part the anonymiser does not understand only
/// the `Content-ID` it keeps.
fn mime_field(name: &str, understood: bool) -> bool {
    name.len() > 1 && (understood || name.eq_ignore_ascii_case("Content-ID"))
}

/// The free-form fields of an SDP part — the origin username, the session
/// name and information as text, the URI's host, an email's local part and
/// domain, a phone field as text — and of its attributes, the value of each
/// the media stack does not define ([`MEDIA_ATTRIBUTES`]) and what each other
/// names ([`media_names`]).
fn sdp(bytes: &[u8], out: &mut Harvested) {
    for field in text_fields(bytes) {
        let value = field.value.trim();
        if value.is_empty() || value == "-" {
            continue;
        }
        match field.key {
            'u' => {
                out.names
                    .hosts
                    .extend(sip_message::header::network_host(value).map(str::to_string));
                out.names.texts.push(value.to_string());
            }
            'e' => {
                let address =
                    value.split([' ', '(', '<', '>']).find(|w| w.contains('@')).unwrap_or(value);
                if let Some((local, domain)) = address.rsplit_once('@') {
                    out.names.texts.push(local.to_string());
                    out.names.hosts.push(domain.to_string());
                }
                out.names.texts.push(value.to_string());
            }
            _ => out.names.texts.push(value.to_string()),
        }
    }
    for attr in attributes(bytes) {
        if MEDIA_ATTRIBUTES.contains(&attr.name.to_ascii_lowercase().as_str()) {
            media_line(&attr, out);
        } else if let Some(value) = attr.value {
            datum(value.trim(), None, out);
        }
    }
}

/// What a line of the media stack names, and the digit runs of its format
/// parameters.
fn media_line(attr: &Attribute, out: &mut Harvested) {
    for name in media_names(attr) {
        match name {
            MediaName::Uri(uri) => datum(&uri, None, out),
            MediaName::Host(host) => out.names.hosts.push(host),
            MediaName::Word(word) => out.names.texts.push(word),
        }
    }
    let line = attribute_line(attr);
    let runs = crate::rewrite::fields::digit_runs(&line).into_iter();
    let numbers =
        runs.filter(|run| crate::rewrite::media_names::format_number(&line, run.start, run.end));
    out.format_numbers.extend(numbers.map(|run| String::from_utf8_lossy(&line[run]).into_owned()));
}

/// One part of a name a line of the media stack holds.
pub(crate) enum MediaName {
    /// A whole value that is a URI.
    Uri(String),
    /// A host name or an address.
    Host(String),
    /// A user part, an opaque id, or a number written with separators.
    Word(String),
}

/// The parts of every name `attr`, an attribute of the media stack, holds
/// ([`crate::rewrite::media_names::named`]): of `user@host` both sides, a
/// port left out. An address standing alone is the address pass's, and
/// digits narrower than a number name no one.
pub(crate) fn media_names(attr: &Attribute) -> Vec<MediaName> {
    let line = attribute_line(attr);
    let named = crate::rewrite::media_names::named(&line).into_iter();
    named.flat_map(|span| parts_of_name(&String::from_utf8_lossy(&line[span]))).collect()
}

fn attribute_line(attr: &Attribute) -> Vec<u8> {
    format!("a={}:{}", attr.name, attr.value.as_deref().unwrap_or_default()).into_bytes()
}

fn parts_of_name(value: &str) -> Vec<MediaName> {
    if is_uri(value) {
        return vec![MediaName::Uri(value.to_string())];
    }
    match value.rsplit_once('@') {
        Some((user, host)) => word(user, crate::plan::MIN_KEY_WIDTH)
            .into_iter()
            .chain([MediaName::Host(host_of(host).to_string())])
            .collect(),
        None if super::names::dotted_name(value) => vec![MediaName::Host(value.to_string())],
        None => word(value, super::PHONE_WIDTH).into_iter().collect(),
    }
}

/// `value` as a word, its `+` left out where it is a number: of digits, at
/// least `width` of them and no address among them.
fn word(value: &str, width: usize) -> Option<MediaName> {
    let literals = crate::rewrite::addresses::literals(value.as_bytes());
    let outside = |i: usize| !literals.iter().any(|&(start, end)| start <= i && i < end);
    let letter = |(i, b): (usize, u8)| outside(i) && (b.is_ascii_alphabetic() || b >= 0x80);
    if value.bytes().enumerate().any(letter) {
        return Some(MediaName::Word(value.to_string()));
    }
    let digits = value.bytes().filter(u8::is_ascii_digit).count();
    (literals.is_empty() && digits >= width)
        .then(|| MediaName::Word(value.trim_start_matches('+').to_string()))
}

/// The data of a control document ([`crate::xml`]); a control-protocol
/// attribute's value is protocol text, never read.
fn control(bytes: &[u8], out: &mut Harvested) {
    for datum_found in crate::xml::data(&String::from_utf8_lossy(bytes)) {
        if datum_found.is_protocol() {
            continue;
        }
        let delimited = datum_found.delimited();
        datum(datum_found.value.trim(), Some(&delimited), out);
    }
}

/// One datum of a body: a URI's hosts and numbers, a message id's domain and
/// local part, or free text — faked as written between its delimiters when
/// it has them, so the rewrite touches only that datum.
fn datum(value: &str, delimited: Option<&str>, out: &mut Harvested) {
    // A URN names a protocol thing (an XML namespace, a service).
    let urn = value.get(..4).is_some_and(|v| v.eq_ignore_ascii_case("urn:"));
    if value.is_empty() || urn || crate::fake::names::vocabulary(value) {
        return;
    }
    if is_uri(value) {
        super::scan_uris(&SipStr::owned(value), out);
        super::names::network_hosts(value, &mut out.names);
        super::names::message_ids(value, &mut out.names);
        return;
    }
    if let Some((local, domain)) = value.rsplit_once('@').filter(|(_, d)| d.contains('.')) {
        out.names.hosts.push(domain.to_string());
        if local.bytes().any(|b| b.is_ascii_alphabetic()) {
            out.names.texts.push(local.to_string());
        }
        return;
    }
    if value.bytes().any(|b| b.is_ascii_alphabetic() || b >= 0x80) {
        out.names.texts.push(delimited.unwrap_or(value).to_string());
    }
}

/// Whether a datum is a URI whose hosts, numbers or message ids are read.
fn is_uri(value: &str) -> bool {
    value.contains("://")
        || ["sip:", "sips:", "tel:", "cid:", "mid:"]
            .iter()
            .any(|s| value.get(..s.len()).is_some_and(|v| v.eq_ignore_ascii_case(s)))
}

/// Every run of four digits or more in `bytes`.
fn digit_runs(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| !b.is_ascii_digit())
        .filter(|run| run.len() >= 4)
        .map(|run| String::from_utf8_lossy(run).into_owned())
        .collect()
}
