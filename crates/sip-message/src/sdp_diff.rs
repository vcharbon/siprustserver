//! Negotiated-media equivalence of two SDP bodies, and their identity but for
//! the origin line ([`same_lines_but_origin`]).
//!
//! [`sdp_media_equivalent`] returns true iff two descriptions steer media the
//! same way, stream by stream: each `m=` line's tokens, and the connection
//! address's tokens, bandwidths, key, direction and attributes the stream
//! takes, a session-level value applying to every stream that states none of
//! its own (RFC 4566 §5). The origin, session name, timing and information lines,
//! line endings and attribute order make no difference. Pure: no clocks, no
//! I/O.

use crate::sdp_doc::{
    direction_of, parse_origin_value, parse_sdp_body, stated_direction, MediaLine, SdpDirection,
    SdpDoc,
};
use lookup_map::{LookupMap, LookupSet};

/// What one section of a description, its session's or a stream's, states of
/// what steers media, each `None` where it states none.
struct Stated<'a> {
    /// The connection address's tokens (RFC 4566 §5.7).
    connection: Option<Vec<&'a str>>,
    /// The bandwidths, sorted.
    bandwidths: Option<Vec<&'a str>>,
    key: Option<&'a str>,
    direction: Option<SdpDirection>,
    attributes: Attributes<'a>,
}

impl<'a> Stated<'a> {
    fn by_session(doc: &'a SdpDoc) -> Self {
        let (c_line, key) = (doc.c_line.as_deref(), doc.key.as_deref());
        Self::of(c_line, &doc.bandwidths, key, &doc.attributes)
    }

    fn by_stream(media: &'a MediaLine) -> Self {
        let (c_line, key) = (media.c_line.as_deref(), media.key.as_deref());
        Self::of(c_line, &media.bandwidths, key, &media.attributes)
    }

    fn of(
        c_line: Option<&'a str>,
        bandwidths: &'a [String],
        key: Option<&'a str>,
        attributes: &'a [String],
    ) -> Self {
        let mut bandwidths: Vec<&str> =
            bandwidths.iter().map(|b| crate::whitespace::trim_end(b)).collect();
        bandwidths.sort_unstable();
        Self {
            connection: c_line.map(|c| crate::whitespace::split(c).collect()),
            bandwidths: (!bandwidths.is_empty()).then_some(bandwidths),
            key: key.map(crate::whitespace::trim_end),
            direction: stated_direction(attributes),
            attributes: Attributes::of(attributes),
        }
    }
}

/// The attributes of one section but its direction, by name.
struct Attributes<'a> {
    /// Each name once, in the order it is first stated.
    names: Vec<&'a str>,
    /// The attributes of each name, sorted.
    named: LookupMap<&'a str, Vec<&'a str>>,
}

impl<'a> Attributes<'a> {
    fn of(attributes: &'a [String]) -> Self {
        let mut read = Self { names: Vec::new(), named: LookupMap::new() };
        for attribute in attributes.iter().filter(|a| direction_of(a).is_none()) {
            let attribute = crate::whitespace::trim_end(attribute);
            let name = attribute_name(attribute);
            let named = read.named.entry(name).or_default();
            if named.is_empty() {
                read.names.push(name);
            }
            named.push(attribute);
        }
        for name in &read.names {
            if let Some(named) = read.named.get_mut(name) {
                named.sort_unstable();
            }
        }
        read
    }

    fn get(&self, name: &str) -> Option<&[&'a str]> {
        self.named.get(name).map(Vec::as_slice)
    }
}

/// An attribute's name: its text up to the first `:` (RFC 4566 §5.13).
fn attribute_name(attribute: &str) -> &str {
    attribute.split_once(':').map_or(attribute, |(name, _)| name)
}

/// The session sections of two descriptions, and what is equal in them,
/// compared once for all the streams that take it.
struct Sessions<'a> {
    a: Stated<'a>,
    b: Stated<'a>,
    same_connection: bool,
    same_bandwidths: bool,
    same_key: bool,
    /// The names whose attributes differ.
    differing: LookupSet<&'a str>,
}

impl<'a> Sessions<'a> {
    fn of(a: &'a SdpDoc, b: &'a SdpDoc) -> Self {
        let (a, b) = (Stated::by_session(a), Stated::by_session(b));
        let names = a.attributes.names.iter().chain(&b.attributes.names).copied();
        Self {
            same_connection: tokens(&a.connection) == tokens(&b.connection),
            same_bandwidths: a.bandwidths == b.bandwidths,
            same_key: a.key == b.key,
            differing: names.filter(|n| a.attributes.get(n) != b.attributes.get(n)).collect(),
            a,
            b,
        }
    }

    /// Whether stream `x` of the one steers media as stream `y` of the other,
    /// at a cost in what the two state themselves, whatever the sessions do.
    fn same_stream(&self, x: &MediaLine, y: &MediaLine) -> bool {
        if (x.port, x.port_count) != (y.port, y.port_count)
            || x.r#type != y.r#type
            || x.transport != y.transport
            || x.formats != y.formats
        {
            return false;
        }
        let (own_x, own_y) = (Stated::by_stream(x), Stated::by_stream(y));
        let (a, b) = (&self.a, &self.b);
        let same_connection = match (&own_x.connection, &own_y.connection) {
            (None, None) => self.same_connection,
            (x, y) => tokens(or(x, &a.connection)) == tokens(or(y, &b.connection)),
        };
        let same_bandwidths = match (&own_x.bandwidths, &own_y.bandwidths) {
            (None, None) => self.same_bandwidths,
            (x, y) => or(x, &a.bandwidths) == or(y, &b.bandwidths),
        };
        let same_key = match (own_x.key, own_y.key) {
            (None, None) => self.same_key,
            (x, y) => x.or(a.key) == y.or(b.key),
        };
        let direction = |own: &Stated, session: &Stated| {
            own.direction.or(session.direction).unwrap_or(SdpDirection::SendRecv)
        };
        same_connection
            && same_bandwidths
            && same_key
            && direction(&own_x, a) == direction(&own_y, b)
            && self.same_attributes(&own_x.attributes, &own_y.attributes)
    }

    /// Whether streams stating `x` and `y` themselves have the same
    /// attributes, those of the session standing under each name a stream
    /// does not state: the names either states are compared, and the sessions
    /// differ under no other.
    fn same_attributes(&self, x: &Attributes<'_>, y: &Attributes<'_>) -> bool {
        let (a, b) = (&self.a.attributes, &self.b.attributes);
        let past_x = y.names.iter().filter(|name| x.get(name).is_none());
        let mut covered = 0usize;
        for name in x.names.iter().chain(past_x) {
            if x.get(name).or_else(|| a.get(name)) != y.get(name).or_else(|| b.get(name)) {
                return false;
            }
            covered = covered.saturating_add(usize::from(self.differing.contains(name)));
        }
        covered == self.differing.len()
    }
}

/// `own`, or `session` where the stream states none.
fn or<'s, T>(own: &'s Option<T>, session: &'s Option<T>) -> &'s Option<T> {
    if own.is_some() {
        own
    } else {
        session
    }
}

/// A connection address's tokens, none where no level states one.
fn tokens<'s, 'a>(connection: &'s Option<Vec<&'a str>>) -> &'s [&'a str] {
    connection.as_deref().unwrap_or_default()
}

/// True iff `a` and `b` describe the same negotiated media session. Bodies
/// that are no session description are equivalent only when equal; empty
/// bodies only to each other. The cost is linear in the two bodies.
pub fn sdp_media_equivalent(a: &[u8], b: &[u8]) -> bool {
    let (Some(doc_a), Some(doc_b)) = (parse_sdp_body(a), parse_sdp_body(b)) else {
        return a == b;
    };
    if doc_a.media.len() != doc_b.media.len() {
        return false;
    }
    let sessions = Sessions::of(&doc_a, &doc_b);
    doc_a.media.iter().zip(&doc_b.media).all(|(x, y)| sessions.same_stream(x, y))
}

/// True iff `relayed` is `sent` as a back-to-back user agent relays a
/// description: the same lines, byte for byte, but for the origin (`o=`),
/// which it may re-originate on its own leg (RFC 3264 §8) into exactly one
/// well-formed origin line, and the order of a section's attributes. Every
/// other line keeps its section and its place; a line ending, CRLF or LF, is
/// no difference.
pub fn same_lines_but_origin(sent: &[u8], relayed: &[u8]) -> bool {
    let origins = |body| lines(body).filter(|line| line.starts_with(b"o=")).collect::<Vec<_>>();
    let relayed_origins = origins(relayed);
    let reoriginated = match relayed_origins.as_slice() {
        [line] => line
            .strip_prefix(b"o=")
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(parse_origin_value)
            .is_some(),
        _ => false,
    };
    (reoriginated || origins(sent) == relayed_origins) && sections(sent) == sections(relayed)
}

/// `body`'s lines without their line endings.
fn lines(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.split(|&byte| byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// One section of a description as [`same_lines_but_origin`] compares it:
/// its lines other than attributes in their order, and its attributes.
#[derive(Default, PartialEq, Eq)]
struct Section<'a> {
    others: Vec<&'a [u8]>,
    attributes: Vec<&'a [u8]>,
}

/// `body`'s lines without their line endings and without its `o=` lines,
/// section by section (the session's, then each `m=` line's), each section's
/// attributes sorted.
fn sections(body: &[u8]) -> Vec<Section<'_>> {
    let mut sections = vec![Section::default()];
    for line in lines(body).filter(|line| !line.starts_with(b"o=")) {
        if line.starts_with(b"m=") {
            sections.push(Section::default());
        }
        if let Some(section) = sections.last_mut() {
            let into =
                if line.starts_with(b"a=") { &mut section.attributes } else { &mut section.others };
            into.push(line);
        }
    }
    for section in &mut sections {
        section.attributes.sort_unstable();
    }
    sections
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8] = b"v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    const A_DIFF_VERSION: &[u8] = b"v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=other\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=sendrecv\r\na=rtpmap:8 PCMA/8000\r\n";
    const A_DIFF_PORT: &[u8] = b"v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    const A_LF_ONLY: &[u8] = b"v=0\no=alice 9 9 IN IP4 127.0.0.1\ns=-\nc=IN IP4 127.0.0.1\nt=0 0\nm=audio 10000 RTP/AVP 8\na=rtpmap:8 PCMA/8000\na=sendrecv\n";

    #[test]
    fn ignores_session_version_and_attr_order() {
        assert!(sdp_media_equivalent(A, A_DIFF_VERSION));
    }

    #[test]
    fn different_port_differs() {
        assert!(!sdp_media_equivalent(A, A_DIFF_PORT));
    }

    #[test]
    fn both_empty_equal_one_empty_differs() {
        assert!(sdp_media_equivalent(b"", b""));
        assert!(!sdp_media_equivalent(A, b""));
    }

    #[test]
    fn line_ending_style_is_not_a_difference() {
        assert!(sdp_media_equivalent(A, A_LF_ONLY));
    }

    #[test]
    fn media_level_attribute_differs() {
        let held = b"v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=inactive\r\n";
        assert!(!sdp_media_equivalent(A, held));
    }

    /// RFC 4566 §5: a session-level value is every stream's default.
    #[test]
    fn a_moved_session_level_address_differs() {
        let moved = String::from_utf8_lossy(A).replace("c=IN IP4 127.0.0.1", "c=IN IP4 192.0.2.7");
        assert!(!sdp_media_equivalent(A, moved.as_bytes()));
    }

    #[test]
    fn one_address_at_either_level_is_the_same() {
        let media_level = b"v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\nc=IN IP4 127.0.0.1\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
        assert!(sdp_media_equivalent(A, media_level));
    }

    #[test]
    fn a_session_level_direction_and_bandwidth_count() {
        let base = String::from_utf8_lossy(A).replace("a=sendrecv\r\n", "");
        let inactive = base.replace("t=0 0\r\n", "t=0 0\r\na=inactive\r\n");
        assert!(sdp_media_equivalent(A, base.as_bytes()), "no direction is sendrecv");
        assert!(!sdp_media_equivalent(base.as_bytes(), inactive.as_bytes()));
        let low = base.replace("t=0 0\r\n", "b=AS:64\r\nt=0 0\r\n");
        let high = base.replace("t=0 0\r\n", "b=AS:512\r\nt=0 0\r\n");
        assert!(!sdp_media_equivalent(low.as_bytes(), high.as_bytes()));
    }

    /// A media-level value overrides the session-level one of the same name.
    #[test]
    fn a_media_level_attribute_overrides_the_session_one() {
        let session = String::from_utf8_lossy(A).replace("t=0 0\r\n", "t=0 0\r\na=ptime:20\r\n");
        let both = format!("{session}a=ptime:30\r\n");
        let media = format!("{}a=ptime:30\r\n", String::from_utf8_lossy(A));
        assert!(sdp_media_equivalent(both.as_bytes(), media.as_bytes()));
    }

    /// A changed key, port count or byte that is no UTF-8 changes the media;
    /// spacing inside a connection line does not.
    #[test]
    fn tokens_and_octets_are_compared() {
        let base = String::from_utf8_lossy(A).into_owned();
        let k1 = format!("{base}k=clear:abc\r\n");
        let k2 = format!("{base}k=clear:xyz\r\n");
        assert!(!sdp_media_equivalent(k1.as_bytes(), k2.as_bytes()), "a changed k=");
        let two = base.replace("m=audio 10000 ", "m=audio 10000/2 ");
        let four = base.replace("m=audio 10000 ", "m=audio 10000/4 ");
        assert!(!sdp_media_equivalent(two.as_bytes(), four.as_bytes()), "a port count");
        let octet = |b: u8| [A, b"a=fmtp:8 x=", &[b], b"\r\n"].concat();
        assert!(!sdp_media_equivalent(&octet(0xe9), &octet(0xff)), "two bytes that are no UTF-8");
        assert!(sdp_media_equivalent(&octet(0xe9), &octet(0xe9)));
        let spaced = base.replace("c=IN IP4 127.0.0.1", "c=IN IP4  127.0.0.1");
        assert!(sdp_media_equivalent(A, spaced.as_bytes()), "a double space inside c=");
    }

    #[test]
    fn extra_m_section_differs() {
        let two = b"v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 10002 RTP/AVP 96\r\n";
        assert!(!sdp_media_equivalent(A, two));
    }

    /// The origin, the line endings and the order of a section's attributes
    /// may differ; a changed line, or an attribute moved to another section,
    /// is another body.
    #[test]
    fn the_same_lines_but_for_the_origin() {
        let reoriginated = String::from_utf8_lossy(A).replace("o=alice 1 1 ", "o=b2bua 7 9 ");
        assert!(same_lines_but_origin(A, reoriginated.as_bytes()));
        assert!(same_lines_but_origin(A_LF_ONLY, A), "LF against CRLF, another origin");
        let reordered = String::from_utf8_lossy(A_DIFF_VERSION).replace("s=other", "s=-");
        assert!(same_lines_but_origin(A, reordered.as_bytes()), "attribute order");
        assert!(!same_lines_but_origin(A, A_DIFF_VERSION), "a session name");
        assert!(!same_lines_but_origin(A, A_DIFF_PORT));
        let session_level = String::from_utf8_lossy(A)
            .replace("a=sendrecv\r\n", "")
            .replace("t=0 0\r\n", "t=0 0\r\na=sendrecv\r\n");
        assert!(!same_lines_but_origin(A, session_level.as_bytes()), "another section");
    }

    /// The relayed copy re-originates into exactly one well-formed origin
    /// line, or keeps the sent one's as they are.
    #[test]
    fn a_dropped_doubled_or_broken_origin_is_another_body() {
        let text = String::from_utf8_lossy(A);
        let dropped = text.replace("o=alice 1 1 IN IP4 127.0.0.1\r\n", "");
        assert!(!same_lines_but_origin(A, dropped.as_bytes()), "dropped");
        let doubled = text.replace("s=-", "o=b2bua 7 9 IN IP4 192.0.2.1\r\ns=-");
        assert!(!same_lines_but_origin(A, doubled.as_bytes()), "doubled");
        let broken = text.replace("o=alice 1 1 ", "o=alice 1 x ");
        assert!(!same_lines_but_origin(A, broken.as_bytes()), "broken");
        assert!(same_lines_but_origin(broken.as_bytes(), broken.as_bytes()), "kept as sent");
        assert!(same_lines_but_origin(dropped.as_bytes(), dropped.as_bytes()), "none sent");
    }
}
