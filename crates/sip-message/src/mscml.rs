//! MSCML (RFC 5022) request/response correlation, read and rewritten at the
//! string level.
//!
//! An MSCML body is one `<MediaServerControl>` root holding one `<request>`,
//! `<response>` or `<notification>`. A request's command element (`<play>`,
//! `<playcollect>`, `<stop>` …) MAY carry a client-defined `id` (§4.1), and the
//! `<response>` that answers it echoes that `id` beside its `request` attribute,
//! which names the command type (§10.2) and reports its outcome in `code`
//! and `reason`. This module reads those attributes, sets or removes the
//! `id` of a request's command element or of a response, and replaces a
//! response's `request`, every other byte of the body kept as it was. It is
//! no XML parser: it walks the leading tags only, skipping the declaration,
//! comments and processing instructions, and reads attribute values in either
//! XML quote, raw (entities are not expanded).

use std::ops::ControlFlow::{Break, Continue};

use crate::cursor::{items, walk};
use crate::header::{HeaderValue, MediaType};
use crate::multipart::entity_parts;
use crate::sip_str::SipStr;

/// The MSCML media type (RFC 5022 §12.1).
pub const CONTENT_TYPE: &str = "application/mediaservercontrol+xml";

/// The root element every MSCML body holds (RFC 5022 §4.1).
const ROOT: &str = "MediaServerControl";

/// One MSCML request: the command element inside `<request>` and the
/// client-defined id it carries, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The command element's name — the token a response's `request` names.
    pub command: String,
    /// The command element's `id` attribute, raw.
    pub id: Option<String>,
}

/// What one MSCML `<response>` reports (RFC 5022 §10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The `request` attribute: the command type answered, raw.
    pub request: Option<String>,
    /// The `code` attribute where it is a three-digit status code of a class
    /// MSCML uses (2xx, 4xx, 5xx, §10.2); `None` where it is absent or
    /// anything else.
    pub code: Option<u16>,
    /// The `reason` attribute, raw.
    pub reason: Option<String>,
    /// The `id` attribute: the client-defined id of the command answered,
    /// echoed (§4.1), raw.
    pub id: Option<String>,
}

/// Whether `content_type` names the MSCML media type, parameters and casing
/// aside.
pub fn is_mscml(content_type: &str) -> bool {
    MediaType::parse(&SipStr::owned(content_type)).is_ok_and(|media| media.is(CONTENT_TYPE))
}

/// The request an MSCML body holds, or `None` where its root holds no
/// `<request>` with a command element.
pub fn request(xml: &str) -> Option<Request> {
    let command = command_element(xml)?;
    Some(Request {
        command: command.name.to_string(),
        id: attribute(xml, &command, "id").map(|a| a.value.to_string()),
    })
}

/// The command element of the root's `<request>`, where the body holds one.
fn command_element(xml: &str) -> Option<Tag<'_>> {
    let mut tags = tags(xml);
    let wrapper = body_element(&mut tags)?;
    if wrapper.name != "request" || wrapper.empty {
        return None;
    }
    tags.next().filter(|tag| !tag.close)
}

/// Every MSCML request a message body carries under `content_type`: the whole
/// body where it is MSCML, each MSCML part of a `multipart/…` body.
pub fn requests_in(content_type: Option<&str>, body: &[u8]) -> Vec<Request> {
    entity_parts(content_type, &[], body)
        .iter()
        .filter(|part| is_mscml(&part.content_type))
        .filter_map(|part| std::str::from_utf8(&part.payload).ok().and_then(request))
        .collect()
}

/// The response an MSCML body holds, or `None` where its root holds no
/// `<response>`. Only the attributes of the response element itself are
/// read: a name that merely ends in `code`, or `code=` inside another
/// attribute's value, is not its code.
pub fn response(xml: &str) -> Option<Response> {
    let element = response_element(xml)?;
    let value = |name: &str| attribute(xml, &element, name).map(|a| a.value);
    Some(Response {
        request: value("request").map(str::to_string),
        code: value("code").and_then(three_digits),
        reason: value("reason").map(str::to_string),
        id: value("id").map(str::to_string),
    })
}

/// Every MSCML response a message body carries under `content_type`, read by
/// the rule of [`requests_in`].
pub fn responses_in(content_type: Option<&str>, body: &[u8]) -> Vec<Response> {
    entity_parts(content_type, &[], body)
        .iter()
        .filter(|part| is_mscml(&part.content_type))
        .filter_map(|part| std::str::from_utf8(&part.payload).ok().and_then(response))
        .collect()
}

/// `value` as a three-digit code of a class MSCML uses, nothing else around
/// it: there are no 1xx, 3xx or 6xx codes in MSCML (RFC 5022 §10.2).
fn three_digits(value: &str) -> Option<u16> {
    match value.as_bytes() {
        [b'2' | b'4' | b'5', b, c] if b.is_ascii_digit() && c.is_ascii_digit() => {
            value.parse().ok()
        }
        _ => None,
    }
}

/// XML white space (XML 1.0 `S`): SP, HTAB, CR and LF.
fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// The `request` attribute of an MSCML body's `<response>` — the command type
/// it answers — or `None` where the root holds no response stating one.
pub fn response_request(xml: &str) -> Option<&str> {
    let response = response_element(xml)?;
    attribute(xml, &response, "request").map(|a| a.value)
}

/// `xml` with its `<response>` element's `id` set to `id`, inserted after the
/// element name where it states none, or removed where `id` is `None`. A body
/// holding no response comes back unchanged.
pub fn with_response_id(xml: &str, id: Option<&str>) -> String {
    response_element(xml)
        .and_then(|response| id_set(xml, &response, response.name_end, id))
        .unwrap_or_else(|| xml.to_string())
}

/// `xml` with its `<response>` element's `request` value replaced by
/// `command`, in place and in the quote it stated. A body holding no response,
/// or a response stating no `request`, comes back unchanged.
pub fn with_response_request(xml: &str, command: &str) -> String {
    response_request_set(xml, command).unwrap_or_else(|| xml.to_string())
}

/// [`with_response_request`], `None` where the body comes back unchanged.
fn response_request_set(xml: &str, command: &str) -> Option<String> {
    let attr = attribute(xml, &response_element(xml)?, "request")?;
    let quote = quote_for(command, attr.quote);
    Some(format!(
        "{}{quote}{command}{quote}{}",
        xml.get(..attr.value_start.checked_sub(1)?)?,
        xml.get(attr.value_end + 1..)?
    ))
}

/// `xml` with the `id` of its request's command element (`<play>`,
/// `<playcollect>` …) set to `id`, appended after the element's last
/// attribute where it states none, or removed where `id` is `None`. A body
/// holding no request with a command element comes back unchanged.
pub fn with_request_id(xml: &str, id: Option<&str>) -> String {
    command_element(xml)
        .and_then(|command| id_set(xml, &command, attributes_end(xml, &command), id))
        .unwrap_or_else(|| xml.to_string())
}

/// Where `tag`'s last attribute ends: the white space before its `>` or
/// `/>` excluded.
fn attributes_end(xml: &str, tag: &Tag<'_>) -> usize {
    xml.get(tag.name_end..tag.attrs_end)
        .map_or(tag.attrs_end, |attrs| tag.name_end + attrs.trim_end_matches(is_xml_space).len())
}

/// `xml` with `element`'s `id` set to `id`, inserted at byte `insert_at`
/// where it states none, or removed where `id` is `None`; `None` where the
/// body comes back unchanged.
fn id_set(xml: &str, element: &Tag<'_>, insert_at: usize, id: Option<&str>) -> Option<String> {
    let stated = attribute(xml, element, "id");
    let mut out = String::with_capacity(xml.len() + id.map_or(0, |v| v.len() + 6));
    match (stated, id) {
        (None, None) => return None,
        (None, Some(value)) => {
            let quote = quote_for(value, '"');
            out.push_str(xml.get(..insert_at)?);
            out.push_str(&format!(" id={quote}{value}{quote}"));
            out.push_str(xml.get(insert_at..)?);
        }
        (Some(attr), Some(value)) => {
            let quote = quote_for(value, attr.quote);
            out.push_str(xml.get(..attr.value_start.checked_sub(1)?)?);
            out.push_str(&format!("{quote}{value}{quote}"));
            out.push_str(xml.get(attr.value_end + 1..)?);
        }
        (Some(attr), None) => {
            out.push_str(xml.get(..attr.start)?);
            out.push_str(xml.get(attr.value_end + 1..)?);
        }
    }
    Some(out)
}

/// The quote a value rides in: `preferred`, unless the value holds it.
fn quote_for(value: &str, preferred: char) -> char {
    match (value.contains(preferred), preferred) {
        (false, _) => preferred,
        (true, '"') => '\'',
        (true, _) => '"',
    }
}

/// The root's `<response>` element, where the body holds one.
fn response_element(xml: &str) -> Option<Tag<'_>> {
    body_element(&mut tags(xml)).filter(|tag| tag.name == "response")
}

/// The element the `<MediaServerControl>` root holds — its first child.
fn body_element<'a>(tags: &mut impl Iterator<Item = Tag<'a>>) -> Option<Tag<'a>> {
    tags.next().filter(|tag| tag.name == ROOT && !tag.close && !tag.empty)?;
    tags.next().filter(|tag| !tag.close)
}

/// One element tag: its name and where it sits in the body.
#[derive(Debug, Clone, Copy)]
struct Tag<'a> {
    name: &'a str,
    /// Where the name ends: the attributes start here.
    name_end: usize,
    /// Where the tag's `>` (or `/>`) starts.
    attrs_end: usize,
    /// `</name>`.
    close: bool,
    /// `<name … />`.
    empty: bool,
}

/// The element tags of a body in document order; the XML declaration,
/// processing instructions, comments, CDATA sections and a DOCTYPE are
/// skipped, and so is character data.
fn tags(xml: &str) -> impl Iterator<Item = Tag<'_>> {
    items(xml.as_bytes(), move |at| tag_from(xml, at))
}

/// The first element tag of `xml` at or after byte `from`, and the position
/// after it.
fn tag_from(xml: &str, from: usize) -> Option<(Tag<'_>, usize)> {
    let read = walk(xml.as_bytes(), from, |at| {
        let Some(open) = xml.get(at..).and_then(|rest| rest.find('<')).map(|p| at + p) else {
            return Break(None);
        };
        let rest = xml.get(open..).unwrap_or_default();
        let skip = [("<?", "?>"), ("<!--", "-->"), ("<![CDATA[", "]]>"), ("<!", ">")]
            .into_iter()
            .find_map(|(lead, end)| Some((lead, end, rest.strip_prefix(lead)?)));
        match skip {
            Some((lead, end, inner)) => match inner.find(end) {
                Some(p) => Continue(open + lead.len() + p + end.len()),
                None => Break(None),
            },
            None => Break(element_tag(xml, open)),
        }
    });
    read.ok().flatten()
}

/// The element tag whose `<` sits at byte `open`, and the position after it.
fn element_tag(xml: &str, open: usize) -> Option<(Tag<'_>, usize)> {
    let close = xml.get(open..)?.starts_with("</");
    let name_start = open + if close { 2 } else { 1 };
    let name_end = name_start
        + xml.get(name_start..)?.find(|c: char| is_xml_space(c) || c == '/' || c == '>')?;
    // A `>` inside a quoted attribute value does not end the tag.
    let mut quote = None;
    let mut gt = None;
    for (offset, c) in xml.get(name_end..)?.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '>') => {
                gt = Some(name_end + offset);
                break;
            }
            (None, _) => {}
        }
    }
    let gt = gt?;
    let empty = !close && xml.get(..gt)?.ends_with('/');
    let tag = Tag {
        name: xml.get(name_start..name_end)?,
        name_end,
        attrs_end: if empty { gt.checked_sub(1)? } else { gt },
        close,
        empty,
    };
    Some((tag, gt + 1))
}

/// One attribute of a tag, located in the body.
#[derive(Debug, Clone, Copy)]
struct Attribute<'a> {
    /// Where the whitespace that leads the attribute starts.
    start: usize,
    /// The raw value, between its quotes.
    value: &'a str,
    value_start: usize,
    value_end: usize,
    quote: char,
}

/// The attribute `name` of `tag`, where it states one in well-formed shape:
/// XML white space before each attribute (XML 1.0 §3.1 `STag`), around `=`
/// optional. The walk stops at the first attribute off that shape.
fn attribute<'a>(xml: &'a str, tag: &Tag<'_>, name: &str) -> Option<Attribute<'a>> {
    let read =
        walk(xml.as_bytes(), tag.name_end, |at| match attribute_at(xml, tag.attrs_end, at) {
            None => Break(None),
            Some((attr_name, attr)) if attr_name == name => Break(Some(attr)),
            Some((_, attr)) => Continue(attr.value_end + 1),
        });
    read.ok().flatten()
}

/// The attribute whose leading white space starts at byte `start` of a tag
/// whose attributes end at `end`, and its name.
fn attribute_at(xml: &str, end: usize, start: usize) -> Option<(&str, Attribute<'_>)> {
    let within = |from: usize| xml.get(from..end);
    let lead_ws =
        |from: usize| within(from).map(|s| s.len() - s.trim_start_matches(is_xml_space).len());
    let space = lead_ws(start)?;
    let mut at = start + space;
    if at >= end || space == 0 {
        return None;
    }
    let name_end = at + within(at)?.find(|c: char| is_xml_space(c) || c == '=')?;
    let attr_name = xml.get(at..name_end)?;
    at = name_end;
    at += lead_ws(at)?;
    if !within(at)?.starts_with('=') {
        return None;
    }
    at += 1;
    at += lead_ws(at)?;
    let quote = within(at)?.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let value_start = at + 1;
    let value_end = value_start + within(value_start)?.find(quote)?;
    let value = xml.get(value_start..value_end)?;
    Some((attr_name, Attribute { start, value, value_start, value_end, quote }))
}

#[cfg(test)]
mod tests;
