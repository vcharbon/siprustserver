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
//!   the body's end.
//!
//! The first delimiter line opens a part, and a close delimiter ends the
//! body. The CRLF before a delimiter line belongs to it, never to the part it
//! ends, so two delimiter lines never share one. What follows the close is
//! the epilogue, never read.

use std::ops::Range;

use super::{Boundary, MultipartRefusal};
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
    let line_starts = std::iter::once(0)
        .chain(memchr::memmem::find_iter(text, b"\r\n").map(|at| at.saturating_add(2)));
    let mut preamble = None;
    let mut blocks = Vec::new();
    let mut open = None;
    for start in line_starts {
        if !text.get(start..).is_some_and(|rest| rest.starts_with(&dash)) {
            continue;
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
            .ok_or(MultipartRefusal::NotADelimiter { at: start })?;
        blocks.push(block_start..block_end);
        match line {
            Line::Open { next } => open = Some(next),
            Line::Close { after } => {
                return Ok(Framing {
                    preamble: preamble.unwrap_or_default(),
                    blocks,
                    epilogue: after..text.len(),
                });
            }
        }
    }
    Err(if open.is_some() { MultipartRefusal::NoClose } else { MultipartRefusal::NoPart })
}

/// What the line at `start` of `text`, which starts with the `dash_len`
/// bytes of `--boundary`, is: a delimiter, the close delimiter, or refused.
fn line_at(text: &[u8], start: usize, dash_len: usize) -> Result<Line, MultipartRefusal> {
    let refused = MultipartRefusal::NotADelimiter { at: start };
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
        assert_eq!(block_texts("pre --b\r\n--b\r\none\r\n--b--\r\nepi\r\n--bb"), ["one"]);
        assert_eq!(block_texts("--b\r\n\r\n--b--"), [""], "an empty part");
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
        let at = |at| Err(MultipartRefusal::NotADelimiter { at });
        assert_eq!(read("--b\r\none\r\n--bb\r\n--b--"), at(10), "a longer line");
        assert_eq!(read("--b\r\none\r\n--b x\r\n--b--"), at(10), "text after it");
        assert_eq!(read("--b\r\none\r\n--b--x\r\n--b--"), at(10), "text after the close");
        assert_eq!(read("--b\r\none\r\n--b-- trailing"), at(10), "text after the padding");
        assert_eq!(read("--bb\r\n--b\r\none\r\n--b--"), at(0), "in the preamble");
        assert_eq!(read("--b\r\n--b--\r\n"), at(5), "one CRLF for two lines");
        assert_eq!(read("--b\none\n--b--\n"), at(0), "LF alone");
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

    /// The scan visits each line start once: a datagram's worth of delimiter
    /// lines, and twice that, read in time linear in the lines.
    #[test]
    fn framing_a_body_of_delimiter_lines_reads_every_part() {
        let lines = 65_535 / "--b\r\n\r\n".len();
        let body = format!("{}--b--", "--b\r\n\r\n".repeat(lines));
        assert_eq!(read(&body).map(|framed| framed.blocks.len()), Ok(lines));
    }
}
