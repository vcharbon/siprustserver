//! Where the message and content ids of a datagram stand (RFC 2392): the
//! value of every `Content-ID` line, the message's and every part head's; the
//! `start` of every media type line (RFC 2387); and the id of every `cid:`
//! URI and both ids of every `mid:` URI, wherever they stand. An id is read
//! as its left side (`id-left`, before its last `@`), which the message-id
//! pass maps, and its right side, a domain, which the names pass maps as it
//! maps every host. A URI writes its id percent-encoded (RFC 2392 §2): its
//! left side is read decoded.

use std::ops::Range;

/// One id: where its left side stands, whether it is written in a URI
/// (percent-encoded), and whether it is a part's Content-ID (a target) or a
/// reference to one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub left: Range<usize>,
    pub right: Range<usize>,
    pub escaped: bool,
    pub target: bool,
}

impl Site {
    /// The left side as the id spells it, a URI's percent-decoded.
    pub fn decoded_left(&self, raw: &[u8]) -> Vec<u8> {
        let left = &raw[self.left.clone()];
        if self.escaped {
            percent_decoded(left)
        } else {
            left.to_vec()
        }
    }

    /// The whole id as it names a part: the left side decoded, `@`, the
    /// domain in lowercase (a domain's case names nothing).
    pub fn id(&self, raw: &[u8]) -> Vec<u8> {
        let mut id = self.decoded_left(raw);
        id.push(b'@');
        id.extend(raw[self.right.clone()].to_ascii_lowercase());
        id
    }
}

/// Every id of `raw`, in wire order, none overlapping.
pub fn sites(raw: &[u8]) -> Vec<Site> {
    let mut out = Vec::new();
    let mut at = 0;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        field_ids(body, at, &mut out);
        uri_ids(body, at, &mut out);
        at += line.len();
    }
    out.sort_by_key(|s| s.left.start);
    out.dedup_by(|later, earlier| later.left.start < earlier.right.end.max(earlier.left.end));
    out
}

/// Whether `at` stands in the left side of an id of `raw`.
pub fn in_left(sites: &[Site], at: usize) -> bool {
    sites.iter().any(|s| s.left.contains(&at))
}

/// The id of a `Content-ID` line and the `start` of a media type line
/// (compact `c` included) standing at `at`.
fn field_ids(line: &[u8], at: usize, out: &mut Vec<Site>) {
    let Some(colon) = line.iter().position(|b| *b == b':') else { return };
    let name = line[..colon].trim_ascii_end();
    let value_at = at + colon + 1;
    let value = &line[colon + 1..];
    if name.eq_ignore_ascii_case(b"Content-ID") {
        out.extend(bare_id(value, value_at, false, true));
    } else if name.eq_ignore_ascii_case(b"Content-Type") || name.eq_ignore_ascii_case(b"c") {
        if let Some(start) = super::params::spanned(value).value_of(value, "start") {
            out.extend(bare_id(&value[start.clone()], value_at + start.start, false, false));
        }
    }
}

/// The ids of every `cid:` and `mid:` URI of the line standing at `at`: a
/// URI opens a token (the line's start, a blank, an angle bracket, a quote, a
/// comma or a `;` before it) and runs to the next such delimiter.
fn uri_ids(line: &[u8], at: usize, out: &mut Vec<Site>) {
    let mut i = 0;
    while i + 4 <= line.len() {
        let scheme = &line[i..i + 4];
        let opens = i == 0 || delimiter(line[i - 1]);
        let cid = scheme.eq_ignore_ascii_case(b"cid:");
        if !(opens && (cid || scheme.eq_ignore_ascii_case(b"mid:"))) {
            i += 1;
            continue;
        }
        let start = i + 4;
        let end =
            line[start..].iter().position(|b| delimiter(*b)).map_or(line.len(), |e| start + e);
        let token = &line[start..end];
        if cid {
            out.extend(id_at(token, at + start, true, false));
        } else {
            let slash = token.iter().position(|b| *b == b'/').unwrap_or(token.len());
            out.extend(id_at(&token[..slash], at + start, true, false));
            if slash < token.len() {
                out.extend(id_at(&token[slash + 1..], at + start + slash + 1, true, false));
            }
        }
        i = end.max(i + 1);
    }
}

/// Whether `b` ends a URI token.
fn delimiter(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'>' | b'"' | b',' | b';')
}

/// The id a field value or parameter value at `at` writes: blanks, quotes and
/// angle brackets around it aside.
fn bare_id(value: &[u8], at: usize, escaped: bool, target: bool) -> Option<Site> {
    let lead =
        value.iter().take_while(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'<')).count();
    let rest = &value[lead..];
    let len = rest
        .iter()
        .position(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'>'))
        .unwrap_or(rest.len());
    id_at(&rest[..len], at + lead, escaped, target)
}

/// The id `id` standing at `at`: its left side before its last `@`, its right
/// side after it; an id with no `@`, or an empty side, names no part.
fn id_at(id: &[u8], at: usize, escaped: bool, target: bool) -> Option<Site> {
    let sign = id.iter().rposition(|b| *b == b'@')?;
    (sign > 0 && sign + 1 < id.len()).then(|| Site {
        left: at..at + sign,
        right: at + sign + 1..at + id.len(),
        escaped,
        target,
    })
}

/// `id` with every `%XX` escape decoded.
pub fn percent_decoded(id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(id.len());
    let mut i = 0;
    while i < id.len() {
        match escape_at(id, i) {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(id[i]);
                i += 1;
            }
        }
    }
    out
}

/// The byte the escape `%XX` opening at `i` of `bytes` spells, if one does.
pub fn escape_at(bytes: &[u8], i: usize) -> Option<u8> {
    let hex = |b: u8| (b as char).to_digit(16).and_then(|d| u8::try_from(d).ok());
    if bytes.get(i) != Some(&b'%') {
        return None;
    }
    Some((hex(*bytes.get(i + 1)?)? << 4) | hex(*bytes.get(i + 2)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(raw: &str) -> Vec<(String, bool)> {
        sites(raw.as_bytes())
            .into_iter()
            .map(|s| (String::from_utf8(s.id(raw.as_bytes())).unwrap(), s.target))
            .collect()
    }

    #[test]
    fn every_content_id_start_and_uri_is_an_id() {
        let raw =
            "Content-Type: multipart/related;type=\"application/sdp\";start=\"<root@H.zz>\"\r\n\
                   Geolocation: <cid:loc%41one@geo.zz>;inserted-by=x\r\n\
                   Call-Info: <mid:m1@h.zz/part1@h.zz>\r\n\
                   X-Acid: acid:no@h.zz\r\nContent-ID: <root@h.zz>\r\n\r\n\
                   <ref href=\"cid:amy.lee@geo.zz\"/>\r\na=mid:audio\r\n";
        assert_eq!(
            ids(raw),
            [
                ("root@h.zz".to_string(), false),
                ("locAone@geo.zz".to_string(), false),
                ("m1@h.zz".to_string(), false),
                ("part1@h.zz".to_string(), false),
                ("root@h.zz".to_string(), true),
                ("amy.lee@geo.zz".to_string(), false),
            ]
        );
    }

    #[test]
    fn an_id_without_a_domain_names_no_part() {
        assert!(ids("Content-ID: <lonely>\r\nGeolocation: <cid:x@>\r\n").is_empty());
    }
}
