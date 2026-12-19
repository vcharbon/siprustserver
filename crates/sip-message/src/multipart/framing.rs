//! The delimiter lines of a multipart body (RFC 2046 §5.1.1), read strictly:
//! where its parts lie, its preamble and what follows its close.
//!
//! A line starts at the body's start or right after a CRLF; line ends are
//! CRLF only. Every line up to the close that starts with `--boundary` is a
//! delimiter line, or the body is refused:
//!
//! - a delimiter is `--boundary`, transport padding (SP / HTAB), then a CRLF
//!   or the body's end;
//! - the close delimiter is `--boundary--`, transport padding, then a CRLF or
//!   the body's end;
//! - a `--boundary` right after a bare LF or a bare CR is refused, since a
//!   reader that takes either for a line end reads a delimiter there;
//! - a line starting with the boundary in another case is refused, since a
//!   reader comparing case aside reads a delimiter there.
//!
//! The first delimiter line opens a part, and the close delimiter ends the
//! body. The CRLF before a delimiter line belongs to it, never to the part it
//! ends, so two delimiter lines never share one. What follows the close is
//! the epilogue: it holds no line starting with `--boundary` in any case and
//! no `--boundary` after a bare line break, so a reader that does not stop at
//! the close reads no further part. The preamble and the epilogue hold no
//! control byte but HTAB, CR and LF.

use std::ops::Range;

use super::{Boundary, DelimiterFault, MultipartRefusal};
use crate::control_bytes::is_control;
use crate::whitespace::is_wsp;

/// Where the pieces of a framed body lie, each as a range of the text
/// [`framing`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Framing {
    /// What precedes the CRLF before the first delimiter line.
    pub(super) preamble: Range<usize>,
    /// Each part's block: from the end of its delimiter line to the CRLF of
    /// the next one.
    pub(super) blocks: Vec<Range<usize>>,
    /// What follows the close delimiter's `--`: its transport padding, its
    /// CRLF and the epilogue.
    pub(super) epilogue: Range<usize>,
}

/// What a line starting with `--boundary` is.
enum Line {
    /// A delimiter; the next part starts at this offset.
    Open { next: usize },
    /// The close delimiter; what follows its `--` starts at this offset.
    Close { after: usize },
}

/// The framing of `text` under `boundary`, or the refusal of the first rule
/// it breaks.
pub(super) fn framing(text: &[u8], boundary: &Boundary) -> Result<Framing, MultipartRefusal> {
    let dash = boundary.dash();
    let mut preamble = None;
    let mut blocks = Vec::new();
    let mut open = None;
    let mut epilogue = None;
    let after_breaks = memchr::memchr2_iter(b'\r', b'\n', text).map(|at| at.saturating_add(1));
    for start in std::iter::once(0).chain(after_breaks) {
        let starts_dash = text.get(start..).and_then(|rest| rest.get(..dash.len()));
        if !starts_dash.is_some_and(|head| head.eq_ignore_ascii_case(&dash)) {
            continue;
        }
        let refused = |fault| MultipartRefusal::Delimiter { at: start, fault };
        let before = preceded_by(text, start);
        match (before, &epilogue) {
            (Before::Text, _) => continue,
            (_, Some(_)) => return Err(refused(DelimiterFault::PastClose)),
            (Before::BareLineBreak, None) => return Err(refused(DelimiterFault::BareLineBreak)),
            (Before::LineStart, None) => {}
        }
        if !text.get(start..).is_some_and(|line| line.starts_with(&dash)) {
            return Err(refused(DelimiterFault::OtherCase));
        }
        let line = line_at(text, start, dash.len())?;
        let Some(block_start) = open else {
            let Line::Open { next } = line else { return Err(MultipartRefusal::NoPart) };
            preamble = Some(0..start.saturating_sub(2));
            open = Some(next);
            continue;
        };
        let block_end = start
            .checked_sub(2)
            .filter(|&end| end >= block_start)
            .ok_or(refused(DelimiterFault::SharedLineBreak))?;
        blocks.push(block_start..block_end);
        match line {
            Line::Open { next } => open = Some(next),
            Line::Close { after } => epilogue = Some(after..text.len()),
        }
    }
    let Some(epilogue) = epilogue else {
        return Err(if open.is_some() {
            MultipartRefusal::NoClose
        } else {
            MultipartRefusal::NoPart
        });
    };
    let framed = Framing { preamble: preamble.unwrap_or_default(), blocks, epilogue };
    discard_text(text, &framed.preamble)?;
    discard_text(text, &framed.epilogue)?;
    Ok(framed)
}

/// Whether the preamble or the epilogue lying at `range` of `text` holds no
/// control byte but HTAB, CR and LF.
fn discard_text(text: &[u8], range: &Range<usize>) -> Result<(), MultipartRefusal> {
    let bytes = text.get(range.clone()).unwrap_or_default();
    match bytes.iter().position(|&b| is_control(b) && b != b'\r' && b != b'\n') {
        Some(at) => Err(MultipartRefusal::DiscardText { at: range.start.saturating_add(at) }),
        None => Ok(()),
    }
}

/// What precedes an occurrence of `--boundary` in a body.
#[derive(Clone, Copy)]
enum Before {
    /// The body's start or a CRLF: the occurrence starts a line.
    LineStart,
    /// A LF with no CR before it, or a CR with no LF after it.
    BareLineBreak,
    /// Any other byte: the occurrence lies inside a line.
    Text,
}

/// What precedes the byte at `at` of `text`.
fn preceded_by(text: &[u8], at: usize) -> Before {
    let Some(last) = at.checked_sub(1) else { return Before::LineStart };
    let before_last = last.checked_sub(1).and_then(|i| text.get(i));
    match (before_last, text.get(last)) {
        (Some(b'\r'), Some(b'\n')) => Before::LineStart,
        (_, Some(b'\n' | b'\r')) => Before::BareLineBreak,
        _ => Before::Text,
    }
}

/// What the line at `start` of `text`, which starts with the `dash_len`
/// bytes of `--boundary`, is: a delimiter, the close delimiter, or refused.
fn line_at(text: &[u8], start: usize, dash_len: usize) -> Result<Line, MultipartRefusal> {
    let refused = MultipartRefusal::Delimiter { at: start, fault: DelimiterFault::NotWhole };
    let after_dash = start.saturating_add(dash_len);
    let rest = text.get(after_dash..).unwrap_or_default();
    let (closes, rest) = match rest.strip_prefix(b"--") {
        Some(after_close) => (true, after_close),
        None => (false, rest),
    };
    let padding = rest.iter().take_while(|&&b| is_wsp(b)).count();
    let tail = rest.get(padding..).unwrap_or_default();
    let line_end = if tail.is_empty() {
        0
    } else if tail.starts_with(b"\r\n") {
        2
    } else {
        return Err(refused);
    };
    if closes {
        return Ok(Line::Close { after: after_dash.saturating_add(2) });
    }
    Ok(Line::Open { next: after_dash.saturating_add(padding).saturating_add(line_end) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &str) -> Result<Framing, MultipartRefusal> {
        framing(body.as_bytes(), &Boundary::parse("b").unwrap())
    }

    fn block_texts(body: &str) -> Vec<&str> {
        let framed = read(body).unwrap_or_else(|refused| panic!("{body:?}: {refused}"));
        framed.blocks.into_iter().map(|r| &body[r]).collect()
    }

    #[test]
    fn a_delimiter_is_a_whole_line() {
        assert_eq!(block_texts("--b\r\none\r\n--b\r\ntwo\r\n--b--\r\n"), ["one", "two"]);
        assert_eq!(block_texts("pre\r\n--b\r\none\r\n--b--"), ["one"], "a preamble");
        assert_eq!(block_texts("\r\n--b\r\none\r\n--b--"), ["one"], "a blank preamble");
        assert_eq!(block_texts("--b \t\r\none\r\n--b-- \t\r\n"), ["one"], "transport padding");
        assert_eq!(block_texts("--b\r\nx--b\r\n--b--"), ["x--b"], "mid-line text");
        assert_eq!(block_texts("pre --b\r\n--b\r\none\r\n--b--\r\nepi --b\r\n"), ["one"]);
        assert_eq!(block_texts("--b\r\n\r\n--b--"), [""], "an empty part");
    }

    fn at(at: usize, fault: DelimiterFault) -> Result<Framing, MultipartRefusal> {
        Err(MultipartRefusal::Delimiter { at, fault })
    }

    #[test]
    fn the_preamble_and_what_follows_the_close() {
        let body = "pre\r\n--b\r\none\r\n--b\r\ntwo\r\n--b--\r\nepi\r\n";
        let framed = read(body).unwrap();
        assert_eq!(&body[framed.preamble], "pre");
        assert_eq!(&body[framed.epilogue], "\r\nepi\r\n");
        let framed = read("--b\r\none\r\n--b--").unwrap();
        assert!(framed.preamble.is_empty() && framed.epilogue.is_empty());
    }

    /// RFC 2046 §5.1.1: a delimiter is recognised by the start of its line, so
    /// a line that starts with one and is none leaves the body with no one
    /// reading.
    #[test]
    fn a_line_starting_with_the_delimiter_is_one() {
        use DelimiterFault::{NotWhole, SharedLineBreak};
        assert_eq!(read("--b\r\none\r\n--bb\r\n--b--"), at(10, NotWhole), "a longer line");
        assert_eq!(read("--b\r\none\r\n--b x\r\n--b--"), at(10, NotWhole), "text after it");
        assert_eq!(read("--b\r\none\r\n--b--x\r\n--b--"), at(10, NotWhole), "after the close");
        assert_eq!(read("--b\r\none\r\n--b-- trailing"), at(10, NotWhole), "after the padding");
        assert_eq!(read("--bb\r\n--b\r\none\r\n--b--"), at(0, NotWhole), "in the preamble");
        assert_eq!(read("--b\r\n--b--\r\n"), at(5, SharedLineBreak), "one CRLF for two lines");
        assert_eq!(read("--b\none\n--b--\n"), at(0, NotWhole), "LF alone");
    }

    /// A `--boundary` after a line break that is no CRLF is refused, preamble
    /// and epilogue included; mid-line it is text.
    #[test]
    fn a_delimiter_after_a_bare_line_break_is_refused() {
        use DelimiterFault::{BareLineBreak, PastClose};
        assert_eq!(read("--b\r\none\n--b\r\ntwo\r\n--b--"), at(9, BareLineBreak), "a bare LF");
        assert_eq!(read("--b\r\none\r--b\r\ntwo\r\n--b--"), at(9, BareLineBreak), "a bare CR");
        assert_eq!(read("--b\r\none\n--b--"), at(9, BareLineBreak), "a bare LF before the close");
        assert_eq!(read("pre\n--b\r\none\r\n--b--"), at(4, BareLineBreak), "in the preamble");
        assert_eq!(read("\n--b\r\none\r\n--b--"), at(1, BareLineBreak), "a bare LF opening it");
        assert_eq!(
            read("--b\r\none\r\n--b--\r\nepi\n--b\r\n"),
            at(21, PastClose),
            "past the close"
        );
        assert_eq!(block_texts("--b\r\none \n x--b\r\n--b--"), ["one \n x--b"], "mid-line");
    }

    /// A reader that does not stop at the close reads no further part: the
    /// epilogue holds no line starting with the delimiter, a whole delimiter
    /// line included.
    #[test]
    fn nothing_past_the_close_reads_as_a_delimiter() {
        use DelimiterFault::PastClose;
        let extra =
            "--b\r\none\r\n--b--\r\n--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b--\r\n";
        assert_eq!(read(extra), at(17, PastClose), "a part framed past the close");
        assert_eq!(read("--b\r\none\r\n--b--\r\n--b--\r\n"), at(17, PastClose), "a second close");
        assert_eq!(read("--b\r\none\r\n--b--\r\n--bb\r\n"), at(17, PastClose), "a longer line");
        assert_eq!(read("--b\r\none\r\n--b--\r\n--B\r\n"), at(17, PastClose), "in another case");
    }

    /// A reader comparing the boundary case aside reads a delimiter wherever
    /// a line starts with it in another case, so such a line is refused.
    #[test]
    fn a_line_starting_with_the_boundary_in_another_case_is_refused() {
        use DelimiterFault::OtherCase;
        let upper = |body: &str| framing(body.as_bytes(), &Boundary::parse("Ab").unwrap());
        assert_eq!(upper("--Ab\r\none\r\n--AB\r\n--Ab--"), at(11, OtherCase), "inside a part");
        assert_eq!(upper("--ab\r\n--Ab\r\none\r\n--Ab--"), at(0, OtherCase), "in the preamble");
        assert_eq!(upper("--Ab\r\none\r\n--aB--"), at(11, OtherCase), "the close");
        let framed = upper("--Ab\r\nx--aB\r\n--Ab--").map(|framed| framed.blocks.len());
        assert_eq!(framed, Ok(1), "mid-line, in any case, it is text");
    }

    /// The preamble and the epilogue hold text: no control byte but HTAB, CR
    /// and LF, so no reader stops at a NUL there.
    #[test]
    fn the_preamble_and_the_epilogue_hold_no_control_byte() {
        let text = |at| Err(MultipartRefusal::DiscardText { at });
        assert_eq!(read("p\0\r\n--b\r\none\r\n--b--"), text(1), "in the preamble");
        assert_eq!(read("--b\r\none\r\n--b--\r\nepi\x7f"), text(20), "in the epilogue");
        assert_eq!(read("--b\r\none\r\n--b-- \t\r\n\x01"), text(19), "after the padding");
        assert!(read("p\tre\r\n--b\r\none\0\r\n--b--\r\ne\tpi\r\n").is_ok(), "content is not text");
    }

    #[test]
    fn a_body_opens_a_part_and_closes() {
        assert_eq!(
            read("--b--\r\n--b\r\none\r\n--b--"),
            Err(MultipartRefusal::NoPart),
            "closes first"
        );
        assert_eq!(read("no delimiter"), Err(MultipartRefusal::NoPart));
        assert_eq!(read(""), Err(MultipartRefusal::NoPart));
        assert_eq!(read("--b\r\none\r\n--b\r\ntwo\r\n"), Err(MultipartRefusal::NoClose));
        assert_eq!(read("--b\r\none\r\n--b"), Err(MultipartRefusal::NoClose));
    }

    /// A datagram's worth of delimiter lines frames one part per line.
    #[test]
    fn framing_a_body_of_delimiter_lines_reads_every_part() {
        let lines = 65_535 / "--b\r\n\r\n".len();
        let body = format!("{}--b--", "--b\r\n\r\n".repeat(lines));
        assert_eq!(read(&body).map(|framed| framed.blocks.len()), Ok(lines));
    }
}
