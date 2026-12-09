//! The head of one MIME part (RFC 2045 §3, RFC 2046 §5.1), read strictly:
//! where it ends, and its fields in wire order.
//!
//! The head ends at the first empty line counted from the block's start: a
//! block starting with one has no fields, and a block holding none is all
//! head and no content, the CRLF ending its last line included. Each line of
//! a head is a field, `name: value`, or a continuation of the field before
//! it, starting with SP or HTAB; a value reads unfolded, its SP and HTAB edges
//! left out. Line ends are CRLF only. A field's name and value are UTF-8 and
//! pass the part-field check a writer runs ([`mime_names`]), so every field
//! read can be written back whole. A part states each [`SingleField`] at most
//! once, and a `Content-Length` it states is its content's length.

use std::ops::Range;

use super::mime_names::{self, SingleField};
use super::MultipartRefusal;
use crate::whitespace::{is_wsp, trim_bytes};

/// One field of a part's head, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartField {
    name: String,
    value: String,
    span: Range<usize>,
}

impl PartField {
    /// The name as the part spells it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value unfolded, its SP and HTAB edges left out.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Where the value lies in the body read: folds included, its edges left
    /// out.
    pub fn span(&self) -> Range<usize> {
        self.span.clone()
    }

    /// The name and the value, owned.
    pub fn pair(&self) -> (String, String) {
        (self.name.clone(), self.value.clone())
    }
}

/// The fields of a part's head, in wire order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartHead {
    fields: Vec<PartField>,
}

impl PartHead {
    /// The head and the content of the part whose block is `block` of `body`,
    /// or why the head does not read.
    pub(super) fn split(
        body: &[u8],
        block: Range<usize>,
    ) -> Result<(PartHead, Range<usize>), MultipartRefusal> {
        let bytes = body.get(block.clone()).ok_or(MultipartRefusal::OutsideBody)?;
        if bytes.starts_with(b"\r\n") {
            return Ok((PartHead::default(), block.start.saturating_add(2)..block.end));
        }
        let (head, content) = match memchr::memmem::find(bytes, b"\r\n\r\n") {
            Some(i) => {
                let head_end = block.start.saturating_add(i);
                (block.start..head_end, head_end.saturating_add(4)..block.end)
            }
            None => {
                let last_crlf = usize::from(bytes.ends_with(b"\r\n")).saturating_mul(2);
                (block.start..block.end.saturating_sub(last_crlf), block.end..block.end)
            }
        };
        let head = PartHead::read(body, head)?;
        head.frames(content.len())?;
        Ok((head, content))
    }

    /// Whether a `Content-Length` the head states is `framed`, the length its
    /// delimiters give the content: a reader that frames a part by it reads
    /// the same content.
    fn frames(&self, framed: usize) -> Result<(), MultipartRefusal> {
        let Some(stated) = self.get(SingleField::ContentLength) else { return Ok(()) };
        if stated.parse::<usize>().ok() == Some(framed) {
            return Ok(());
        }
        Err(MultipartRefusal::ContentLength { stated: stated.to_string(), framed })
    }

    /// The fields of the head lying at `head` of `body`, or the refusal of
    /// its first line that is no field.
    fn read(body: &[u8], head: Range<usize>) -> Result<PartHead, MultipartRefusal> {
        let mut fields = Vec::new();
        let mut open: Option<(Range<usize>, Range<usize>)> = None;
        for line in lines(body, head) {
            let text = body.get(line.clone()).unwrap_or_default();
            if text.first().copied().is_some_and(is_wsp) {
                let Some((_, value)) = open.as_mut() else {
                    return Err(head_line("a continuation line with no field before it"));
                };
                value.end = line.end;
                continue;
            }
            if let Some((name, value)) = open.take() {
                fields.push(field(body, name, value)?);
            }
            let colon =
                memchr::memchr(b':', text).ok_or_else(|| head_line("a line with no colon"))?;
            let name_end = line.start.saturating_add(colon);
            open = Some((line.start..name_end, name_end.saturating_add(1)..line.end));
        }
        if let Some((name, value)) = open {
            fields.push(field(body, name, value)?);
        }
        let head = PartHead { fields };
        if let Some(twice) =
            SingleField::ALL.into_iter().find(|&f| head.values(f.name()).nth(1).is_some())
        {
            return Err(MultipartRefusal::Repeated { name: twice.name() });
        }
        Ok(head)
    }

    /// The value of `field`, `None` when the part states none.
    pub fn get(&self, field: SingleField) -> Option<&str> {
        self.values(field.name()).next()
    }

    /// The value of every field named `name` in full, case aside, in wire
    /// order.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let named = self.fields.iter().filter(move |f| f.name.eq_ignore_ascii_case(name));
        named.map(|f| f.value.as_str())
    }

    /// Every field, in wire order.
    pub fn fields(&self) -> &[PartField] {
        &self.fields
    }

    /// Every field but those of `own`, in wire order.
    pub fn fields_but<'a>(&'a self, own: &'a [SingleField]) -> impl Iterator<Item = &'a PartField> {
        let is_own = |f: &PartField| own.iter().any(|s| s.is(&f.name));
        self.fields.iter().filter(move |f| !is_own(f))
    }

    /// [`fields_but`](Self::fields_but) as owned `(name, value)` pairs.
    pub fn pairs_but(&self, own: &[SingleField]) -> Vec<(String, String)> {
        self.fields_but(own).map(PartField::pair).collect()
    }
}

fn head_line(reason: &str) -> MultipartRefusal {
    MultipartRefusal::HeadLine { reason: reason.to_string() }
}

/// The CRLF-ended lines of `bytes[range]`, each as its range in `bytes`, the
/// CRLF left out; the last line ends with the range. An empty range holds no
/// line.
fn lines(bytes: &[u8], range: Range<usize>) -> Vec<Range<usize>> {
    let text = bytes.get(range.clone()).unwrap_or_default();
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut at = range.start;
    for found in memchr::memmem::find_iter(text, b"\r\n") {
        let end = range.start.saturating_add(found);
        out.push(at..end);
        at = end.saturating_add(2);
    }
    out.push(at..range.end);
    out
}

/// The field whose name lies at `name` of `body` and whose raw value, folds
/// included, lies at `raw`, or why it is none: a name or value that is not
/// UTF-8, or a field [`mime_names::field_refusal`] refuses.
fn field(
    body: &[u8],
    name: Range<usize>,
    raw: Range<usize>,
) -> Result<PartField, MultipartRefusal> {
    let name = trim_bytes(body.get(name).unwrap_or_default());
    let bytes = body.get(raw.clone()).unwrap_or_default();
    let lead = bytes.iter().take_while(|&&b| is_wsp(b) || b == b'\r' || b == b'\n').count();
    let trail = bytes.iter().rev().take_while(|&&b| is_wsp(b)).count();
    let start = raw.start.saturating_add(lead);
    let span = start..raw.end.saturating_sub(trail).max(start);
    let mut unfolded = Vec::with_capacity(bytes.len());
    let mut from = 0;
    for crlf in memchr::memmem::find_iter(bytes, b"\r\n") {
        unfolded.extend_from_slice(bytes.get(from..crlf).unwrap_or_default());
        from = crlf.saturating_add(2);
    }
    unfolded.extend_from_slice(bytes.get(from..).unwrap_or_default());
    let (Ok(name), Ok(value)) =
        (std::str::from_utf8(name), std::str::from_utf8(trim_bytes(&unfolded)))
    else {
        return Err(head_line("a name or value that is not UTF-8"));
    };
    mime_names::field_refusal(name, value).map_err(|refused| head_line(&refused.to_string()))?;
    Ok(PartField { name: name.to_string(), value: value.to_string(), span })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(block: &str) -> (PartHead, &str) {
        let (head, content) = PartHead::split(block.as_bytes(), 0..block.len()).unwrap();
        (head, &block[content])
    }

    fn refusal(block: &[u8]) -> MultipartRefusal {
        PartHead::split(block, 0..block.len()).expect_err("the head does not read")
    }

    fn names(head: &PartHead) -> Vec<&str> {
        head.fields().iter().map(PartField::name).collect()
    }

    #[test]
    fn the_head_ends_at_the_first_empty_line() {
        let (head, content) = split("Content-Type: text/plain\r\nX-A: 1\r\n\r\nbody\r\n\r\nmore");
        assert_eq!(head.get(SingleField::ContentType), Some("text/plain"));
        assert_eq!(head.values("x-a").collect::<Vec<_>>(), ["1"]);
        assert_eq!(content, "body\r\n\r\nmore");
    }

    #[test]
    fn a_block_starting_with_an_empty_line_has_no_fields() {
        let (head, content) = split("\r\nContent-Type: application/sdp\r\n\r\nv=0");
        assert!(head.fields().is_empty());
        assert_eq!(content, "Content-Type: application/sdp\r\n\r\nv=0");
        let (head, content) = split("");
        assert!(head.fields().is_empty() && content.is_empty(), "an empty block");
    }

    #[test]
    fn a_block_with_no_empty_line_is_all_head() {
        let (head, content) = split("Content-Type: application/x\r\nContent-ID: <p1>");
        assert_eq!(head.get(SingleField::ContentType), Some("application/x"));
        assert_eq!(head.get(SingleField::ContentId), Some("<p1>"));
        assert_eq!(content, "");
        let (head, _) = split("Content-ID: <p1>\r\n");
        assert_eq!(names(&head), ["Content-ID"], "the last line's CRLF ends it");
    }

    #[test]
    fn a_continuation_belongs_to_the_field_before_it() {
        let block =
            "Content-Type:\r\n application/sdp\r\nX-Note: first\r\n Content-Type: x\r\n\r\n";
        let (head, _) = split(block);
        assert_eq!(head.get(SingleField::ContentType), Some("application/sdp"));
        assert_eq!(head.values("x-note").collect::<Vec<_>>(), ["first Content-Type: x"]);
        assert_eq!(names(&head), ["Content-Type", "X-Note"], "the continuation is no field");
        let spans: Vec<&str> = head.fields().iter().map(|f| &block[f.span()]).collect();
        assert_eq!(spans, ["application/sdp", "first\r\n Content-Type: x"]);
    }

    #[test]
    fn whitespace_is_sp_and_htab_only() {
        let (head, _) = split("X-A:\u{a0}1\u{a0}\r\nX-B : 2\r\n\r\n");
        assert_eq!(head.values("x-a").collect::<Vec<_>>(), ["\u{a0}1\u{a0}"]);
        assert_eq!(head.values("x-b").collect::<Vec<_>>(), ["2"], "SP before the colon");
        assert!(matches!(
            refusal(b"\x0bContent-Type: text/plain\r\n\r\n"),
            MultipartRefusal::HeadLine { .. }
        ));
    }

    /// RFC 2045 §3: a head is fields; a line that is none leaves the part with
    /// no one reading, so the head is refused.
    #[test]
    fn a_line_that_is_no_field_is_refused() {
        let no_field = [
            b"X-A: 1\r\nno colon here\r\n\r\n".as_slice(),
            b" X-A: 1\r\n\r\n",
            b"X-A: a\nInjected: 1\r\n\r\n",
            b"X-A: a\rb\r\n\r\n",
            b"X-A: a\0b\r\n\r\n",
            b"X B: 2\r\n\r\n",
            b": 2\r\n\r\n",
            b"X-A: caf\xe9\r\n\r\n",
        ];
        for block in no_field {
            let refused = refusal(block);
            assert!(
                matches!(refused, MultipartRefusal::HeadLine { .. }),
                "{:?}: {refused:?}",
                String::from_utf8_lossy(block)
            );
        }
    }

    #[test]
    fn a_field_stated_once_is_refused_twice() {
        let values = ["text/plain", "render", "binary", "<p1@example.invalid>", "0"];
        for (field, value) in SingleField::ALL.into_iter().zip(values) {
            let name = field.name();
            let block =
                format!("{name}: {value}\r\nX-A: 1\r\n{}: {value}\r\n\r\n", name.to_lowercase());
            assert_eq!(refusal(block.as_bytes()), MultipartRefusal::Repeated { name });
        }
        let (head, _) = split("X-A: 1\r\nX-A: 2\r\n\r\n");
        assert_eq!(head.values("X-A").collect::<Vec<_>>(), ["1", "2"], "any other field repeats");
    }

    /// A reader that frames a part by its `Content-Length` reads the content
    /// the delimiters frame, or the part is refused.
    #[test]
    fn a_stated_content_length_is_the_framed_one() {
        let (_, content) = split("Content-Length: 5\r\n\r\nhello");
        assert_eq!(content, "hello");
        let (_, content) = split("Content-ID: <p1>\r\nContent-Length: 0");
        assert_eq!(content, "", "a block with no empty line holds no content");
        assert_eq!(
            refusal(b"content-length: 2\r\n\r\nhello"),
            MultipartRefusal::ContentLength { stated: "2".into(), framed: 5 }
        );
        assert!(matches!(
            refusal(b"Content-Length: five\r\n\r\nhello"),
            MultipartRefusal::HeadLine { .. }
        ));
    }

    /// RFC 2045 §3: a part head knows no SIP compact form; `c` and `l` are
    /// opaque fields, neither typing nor framing the part.
    #[test]
    fn a_compact_form_is_an_opaque_field() {
        let (head, content) = split("c: application/sdp\r\nl: 2\r\n\r\nv=0");
        assert_eq!(head.get(SingleField::ContentType), None);
        assert_eq!(head.values("c").collect::<Vec<_>>(), ["application/sdp"]);
        assert_eq!(content, "v=0");
        let (head, _) = split("c: no media type\r\n\r\n");
        assert_eq!(names(&head), ["c"]);
    }
}
