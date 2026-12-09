//! A multipart body framed by hand, legal under RFC 2046 §5.1 and RFC 2045
//! §3 but shaped to be hard to read: each [`Quirk`] is one way a writer may
//! lawfully differ from the tidy framing [`sip_message::multipart::compose`]
//! produces. The session description sits where a conforming reader finds it,
//! the first one of a `mixed` body and the last of an `alternative` one, at
//! most three multipart levels deep.
//!
//! No line of a part's content starts with the delimiter: the boundary text
//! appears inside a line only, never at its start (RFC 2046 §5.1.1).

use super::framing::Extra;

/// One lawful oddity of a hand-framed multipart body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Quirk {
    /// Text before the first delimiter, shaped like a part holding a
    /// description.
    Preamble = 1 << 0,
    /// Text after the close delimiter, the delimiter's text inside a line.
    Epilogue = 1 << 1,
    /// SP and HTAB after every delimiter, the close one included.
    Padding = 1 << 2,
    /// A 70-character boundary of every special `bchars` character, spaces
    /// inside, quoted on the `Content-Type`.
    OddBoundary = 1 << 3,
    /// The container's type and parameter names in odd case, an extension
    /// parameter before the boundary, spaces around `;` and `=`.
    TypeCase = 1 << 4,
    /// Part header names in odd case, folded values, extra spaces after the
    /// colon, an explicit `session` disposition on the description.
    PartHeads = 1 << 5,
    /// A part with no header at all, `text/plain` by default.
    Headless = 1 << 6,
    /// Eight more parts beside the description.
    Many = 1 << 7,
    /// The boundary's text inside a line of a part.
    MidLine = 1 << 8,
    /// The description three multipart levels deep.
    Deep = 1 << 9,
}

impl Quirk {
    pub const ALL: [Quirk; 10] = [
        Quirk::Preamble,
        Quirk::Epilogue,
        Quirk::Padding,
        Quirk::OddBoundary,
        Quirk::TypeCase,
        Quirk::PartHeads,
        Quirk::Headless,
        Quirk::Many,
        Quirk::MidLine,
        Quirk::Deep,
    ];

    fn label(self) -> &'static str {
        match self {
            Quirk::Preamble => "preamble",
            Quirk::Epilogue => "epilogue",
            Quirk::Padding => "padding",
            Quirk::OddBoundary => "odd-boundary",
            Quirk::TypeCase => "type-case",
            Quirk::PartHeads => "part-heads",
            Quirk::Headless => "headless",
            Quirk::Many => "many",
            Quirk::MidLine => "mid-line",
            Quirk::Deep => "deep",
        }
    }
}

/// A set of [`Quirk`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Quirks(u16);

impl Quirks {
    pub const NONE: Quirks = Quirks(0);

    /// The set of `quirks`.
    pub fn of(quirks: &[Quirk]) -> Self {
        Quirks(quirks.iter().fold(0, |acc, q| acc | *q as u16))
    }

    /// The set whose bits `bits` names, unknown bits left out.
    pub fn from_bits(bits: u16) -> Self {
        Quirks(bits & Quirks::of(&Quirk::ALL).0)
    }

    pub fn has(self, q: Quirk) -> bool {
        self.0 & q as u16 != 0
    }

    /// The quirks' names joined by `+`, `none` for the empty set.
    pub fn label(self) -> String {
        let names: Vec<&str> =
            Quirk::ALL.iter().filter(|q| self.has(**q)).map(|q| q.label()).collect();
        if names.is_empty() {
            "none".to_string()
        } else {
            names.join("+")
        }
    }
}

const TIDY_BOUNDARY: &str = "fz-ugly-0";

/// 70 characters: every special `bcharsnospace` character, spaces inside,
/// none last (RFC 2046 §5.1.1).
const ODD_BOUNDARY: &str = "'()+_,-./:=? odd boundary 'with' (spaces) +_,-./:=? x0123456789 ABCDEz";

/// A multipart writer that honours `quirks` while it frames.
struct Writer {
    quirks: Quirks,
    depth: usize,
}

impl Writer {
    fn has(&self, q: Quirk) -> bool {
        self.quirks.has(q)
    }

    /// The boundary of the container at this writer's depth.
    fn boundary(&self) -> String {
        let base = if self.has(Quirk::OddBoundary) { ODD_BOUNDARY } else { TIDY_BOUNDARY };
        match self.depth {
            0 => base.to_string(),
            d => format!("{}{d}", &base[..base.len() - 1]),
        }
    }

    /// The `Content-Type` value of a `subtype` container under `boundary`.
    fn container_type(&self, subtype: &str, boundary: &str) -> String {
        let quoted = format!("\"{boundary}\"");
        let value = if self.has(Quirk::OddBoundary) { quoted.as_str() } else { boundary };
        if self.has(Quirk::TypeCase) {
            let subtype = if subtype == "mixed" { "MIXED" } else { "Alternative" };
            format!("Multipart/{subtype} ; x-fz = \"a;b=c\" ;  BOUNDARY={value}")
        } else {
            format!("multipart/{subtype};boundary={value}")
        }
    }

    /// A part's head: `content_type` and `disposition` as `PartHeads` writes them.
    fn head(&self, content_type: &str, disposition: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        if self.has(Quirk::PartHeads) {
            out.extend_from_slice(b"content-TYPE:   ");
            out.extend_from_slice(fold(content_type).as_bytes());
            out.extend_from_slice(b"\r\n");
            if let Some(d) = disposition {
                out.extend_from_slice(b"CONTENT-disposition:\t");
                out.extend_from_slice(fold(d).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        } else {
            out.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
            if let Some(d) = disposition {
                out.extend_from_slice(format!("Content-Disposition: {d}\r\n").as_bytes());
            }
        }
        out
    }

    /// A delimiter line's end: padding when asked, then CRLF.
    fn line_end(&self) -> &'static [u8] {
        if self.has(Quirk::Padding) {
            b" \t \r\n"
        } else {
            b"\r\n"
        }
    }

    /// Frame `parts` (head, content) under `boundary`: preamble, delimiters,
    /// close delimiter and epilogue as the quirks ask.
    fn frame(&self, boundary: &str, parts: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        if self.has(Quirk::Preamble) {
            out.extend_from_slice(
                b"This is a preamble; a reader ignores it.\r\n\
Content-Type: application/sdp\r\n\r\nv=0 is no description here\r\n",
            );
        }
        for (head, content) in parts {
            if !out.is_empty() {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(format!("--{boundary}").as_bytes());
            out.extend_from_slice(self.line_end());
            out.extend_from_slice(head);
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(content);
        }
        out.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());
        out.extend_from_slice(self.line_end());
        if self.has(Quirk::Epilogue) {
            out.extend_from_slice(
                format!("epilogue: a reader stops at --{boundary}-- and ignores this\r\n")
                    .as_bytes(),
            );
        }
        out
    }

    /// The parts beside the description: `extra`, then what `Headless`,
    /// `Many` and `MidLine` add.
    fn extras(&self, extra: Extra, boundary: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out =
            vec![(self.head(extra.content_type(), Some(extra.disposition())), extra.payload())];
        if self.has(Quirk::Headless) {
            out.push((Vec::new(), b"a part with no header, text/plain by default\r\n".to_vec()));
        }
        if self.has(Quirk::Many) {
            for i in 0..8 {
                let text = format!("note {i}: zo\u{eb}\r\n");
                out.push((
                    self.head(Extra::Text.content_type(), Some(Extra::Text.disposition())),
                    text.into_bytes(),
                ));
            }
        }
        if self.has(Quirk::MidLine) {
            let text = format!("a line holding --{boundary} inside it, then --{boundary}--\r\n");
            out.push((
                self.head(Extra::Text.content_type(), Some(Extra::Text.disposition())),
                text.into_bytes(),
            ));
        }
        out
    }

    /// The description's part.
    fn description(&self, sdp: &str) -> (Vec<u8>, Vec<u8>) {
        let disposition = self.has(Quirk::PartHeads).then_some("session;handling=required");
        (self.head("application/sdp", disposition), sdp.as_bytes().to_vec())
    }
}

/// `value` folded after its first `;`, when it has one (RFC 2045 §3, RFC 822
/// §3.1.1).
fn fold(value: &str) -> String {
    match value.split_once(';') {
        Some((head, tail)) => format!("{head};\r\n\t{tail}"),
        None => value.to_string(),
    }
}

/// `sdp` framed by hand under `quirks` beside `extra`: the body's
/// `Content-Type` and bytes. The description is the first of a `mixed` body,
/// or with [`Quirk::Deep`] the last of an `alternative` one inside a `mixed`
/// one inside the message's `mixed` body.
pub fn frame(extra: Extra, quirks: Quirks, sdp: &str) -> (String, Vec<u8>) {
    let outer = Writer { quirks, depth: 0 };
    let boundary = outer.boundary();
    let description = if quirks.has(Quirk::Deep) {
        let middle = Writer { quirks, depth: 1 };
        let inner = Writer { quirks, depth: 2 };
        let (ib, mb) = (inner.boundary(), middle.boundary());
        let alt = inner.frame(
            &ib,
            &[
                (inner.head(Extra::Text.content_type(), None), b"see the description\r\n".to_vec()),
                inner.description(sdp),
            ],
        );
        let alt_part = (middle.head(&inner.container_type("alternative", &ib), None), alt);
        let mixed = middle.frame(
            &mb,
            &[
                alt_part,
                (
                    middle.head(Extra::Xml.content_type(), Some(Extra::Xml.disposition())),
                    Extra::Xml.payload(),
                ),
            ],
        );
        (outer.head(&middle.container_type("mixed", &mb), None), mixed)
    } else {
        outer.description(sdp)
    };
    let mut parts = vec![description];
    parts.extend(outer.extras(extra, &boundary));
    (outer.container_type("mixed", &boundary), outer.frame(&boundary, &parts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_message::header::{HeaderValue, MediaType, ParamValue};
    use sip_message::multipart::{decompose, sdp_range};
    use sip_message::SipStr;

    const SDP: &str = crate::OFFER_SDP;

    fn every_set() -> impl Iterator<Item = Quirks> {
        (0..1u16 << Quirk::ALL.len()).map(Quirks::from_bits)
    }

    fn media(ct: &str) -> MediaType {
        MediaType::parse(&SipStr::owned(ct)).expect("the Content-Type parses")
    }

    /// Under every set of quirks, beside every extra, a reader finds the
    /// description byte-exact.
    #[test]
    fn a_reader_finds_the_description_under_every_set_of_quirks() {
        for quirks in every_set() {
            for extra in Extra::ALL {
                let (ct, body) = frame(extra, quirks, SDP);
                let found = sdp_range(&media(&ct), None, &body).map(|r| &body[r]);
                assert_eq!(found, Some(SDP.as_bytes()), "{} {}", extra.label(), quirks.label());
            }
        }
    }

    /// The message's body walks back into every part it was framed from, the
    /// extra's content byte-exact; the preamble and the epilogue are no part.
    #[test]
    fn the_body_decomposes_into_its_parts() {
        for quirks in every_set() {
            let (ct, body) = frame(Extra::Binary, quirks, SDP);
            let boundary =
                media(&ct).param("boundary").and_then(ParamValue::as_str).map(str::to_string);
            let boundary = boundary.expect("a boundary");
            let parts = decompose(&body, &boundary)
                .unwrap_or_else(|r| panic!("{}: refused {r:?}", quirks.label()));
            let more = usize::from(quirks.has(Quirk::Headless))
                + if quirks.has(Quirk::Many) { 8 } else { 0 }
                + usize::from(quirks.has(Quirk::MidLine));
            assert_eq!(parts.len(), 2 + more, "{}", quirks.label());
            let binary = &body[parts[1].offset..parts[1].offset + parts[1].len];
            assert_eq!(binary, Extra::Binary.payload().as_slice(), "{}", quirks.label());
        }
    }

    /// Every boundary is 1 to 70 `bchars`, its last no space, and no line of
    /// the body but a delimiter starts with `--` and a boundary of the body
    /// (RFC 2046 §5.1.1).
    #[test]
    fn every_boundary_is_legal_and_starts_no_content_line() {
        for quirks in every_set() {
            let boundaries: Vec<String> =
                (0..3).map(|depth| Writer { quirks, depth }.boundary()).collect();
            let (_, body) = frame(Extra::Text, quirks, SDP);
            let body = String::from_utf8_lossy(&body);
            for b in &boundaries {
                assert!((1..=70).contains(&b.len()) && !b.ends_with(' '), "{b:?}");
                let special = "'()+_,-./:=? ";
                assert!(
                    b.chars().all(|c| c.is_ascii_alphanumeric() || special.contains(c)),
                    "{b:?}"
                );
            }
            for line in body.split("\r\n") {
                for b in &boundaries {
                    let dash = format!("--{b}");
                    if let Some(rest) = line.strip_prefix(&dash) {
                        let rest = rest.strip_prefix("--").unwrap_or(rest);
                        assert!(
                            rest.trim_matches([' ', '\t']).is_empty(),
                            "{}: {line:?}",
                            quirks.label()
                        );
                    }
                }
            }
        }
    }
}
