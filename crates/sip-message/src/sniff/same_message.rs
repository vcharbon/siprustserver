//! Whether two datagrams carry one message: the identity a retransmission is
//! held to, read on the bytes so nothing a sender wrote is normalised away.

use super::head_end;
use crate::parser::custom::compact_forms::expanded_name;

/// Whether `a` and `b` are the same message up to the order between header
/// fields of DIFFERENT names, which RFC 3261 §7.3.1 makes insignificant.
///
/// Equal means: the same start line; for each header, the same rows in the
/// same order, each row equal byte for byte (its name's spelling,
/// continuation lines and line ending included); and the same blank line and
/// body byte for byte. Rows belong to one header by the name they spell, ASCII
/// case aside and a compact form read as its long form (§7.3.3), so a row
/// re-spelled is another message and so are two spellings of one header
/// swapped.
///
/// A header block stored apart from its body, with or without the blank line
/// that ends it, compares the same way: rows with no blank line behind them
/// have an empty tail, so a caller holding head and body apart compares the
/// heads here and the bodies byte for byte.
pub fn same_message(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    if start_line(a) != start_line(b) {
        return false;
    }
    match (Layout::of(a), Layout::of(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// `copy` with its header rows moved into the order of `reference`'s: each
/// row of `reference` in turn takes the next row of `copy` naming the same
/// header (as [`same_message`] names one), and the rows of `copy` left over
/// follow in their own order. The start line, every row's bytes, and the
/// blank line and body are kept as `copy` has them, so the result is `copy`'s
/// bytes rearranged: where the two are [`same_message`], it is `reference`'s
/// bytes, and where they are not, a byte comparison
/// with `reference` finds the first row that truly differs. `None` where
/// either has no start line.
pub fn aligned_rows(reference: &[u8], copy: &[u8]) -> Option<Vec<u8>> {
    let order = Rows::of(reference)?;
    let rows = Rows::of(copy)?;
    let mut taken = vec![false; rows.rows.len()];
    let mut out = Vec::with_capacity(copy.len());
    out.extend_from_slice(copy.get(..rows.start_line_end)?);
    for wanted in &order.rows {
        let next =
            rows.rows.iter().zip(taken.iter_mut()).find(|(r, t)| !**t && r.name == wanted.name);
        if let Some((row, t)) = next {
            *t = true;
            out.extend_from_slice(copy.get(row.span.clone())?);
        }
    }
    for (row, _) in rows.rows.iter().zip(&taken).filter(|(_, t)| !**t) {
        out.extend_from_slice(copy.get(row.span.clone())?);
    }
    out.extend_from_slice(copy.get(rows.tail_from..)?);
    Some(out)
}

/// One datagram cut at its rows, the rows grouped by name in wire order.
#[derive(Debug, PartialEq, Eq)]
struct Layout<'a> {
    start_line: &'a [u8],
    /// Each row's name as the header it names, and the row's bytes; sorted by
    /// that name, stably, so the rows of one header keep their order.
    rows: Vec<(Vec<u8>, &'a [u8])>,
    /// The blank line that ends the header block, and the body behind it;
    /// empty for a header block with no blank line.
    tail: &'a [u8],
}

impl<'a> Layout<'a> {
    fn of(raw: &'a [u8]) -> Option<Layout<'a>> {
        let read = Rows::of(raw)?;
        let mut rows = Vec::with_capacity(read.rows.len());
        for row in read.rows {
            rows.push((row.name, raw.get(row.span)?));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        Some(Layout {
            start_line: raw.get(..read.start_line_end)?,
            rows,
            tail: raw.get(read.tail_from..)?,
        })
    }
}

/// Where a datagram's start line, header rows and tail lie, in wire order.
struct Rows {
    start_line_end: usize,
    rows: Vec<Row>,
    /// Where the blank line that ends the header block starts; the datagram's
    /// end for a header block with no blank line.
    tail_from: usize,
}

/// One header row: the header it names, and its bytes (continuation lines and
/// line ending included).
struct Row {
    name: Vec<u8>,
    span: std::ops::Range<usize>,
}

impl Rows {
    fn of(raw: &[u8]) -> Option<Rows> {
        let end = head_end(raw).unwrap_or(raw.len());
        let mut lines = raw.get(..end)?.split_inclusive(|&b| b == b'\n');
        let start_line_end = lines.next()?.len();
        let mut pos = start_line_end;
        let mut rows: Vec<Row> = Vec::new();
        for line in lines {
            let content = line.strip_suffix(b"\n").unwrap_or(line);
            if content.strip_suffix(b"\r").unwrap_or(content).is_empty() {
                break;
            }
            match rows.last_mut() {
                Some(row) if matches!(line.first(), Some(b' ' | b'\t')) => {
                    row.span.end = pos + line.len();
                }
                _ => rows.push(Row {
                    name: match line.iter().position(|&b| b == b':') {
                        Some(colon) => name_of(line.get(..colon)?),
                        None => Vec::new(),
                    },
                    span: pos..pos + line.len(),
                }),
            }
            pos += line.len();
        }
        Some(Rows { start_line_end, rows, tail_from: pos })
    }
}

/// The first line of `raw`, its line ending included.
fn start_line(raw: &[u8]) -> Option<&[u8]> {
    raw.split_inclusive(|&b| b == b'\n').next()
}

/// A row's name as the header it names, which groups the rows of one header:
/// a compact form expanded, ASCII-lowercased, every other byte kept
/// (whitespace before the colon included). A name that is not UTF-8 is only
/// lowercased.
fn name_of(raw: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(raw) {
        Ok(name) => expanded_name(name).to_ascii_lowercase().into_bytes(),
        Err(_) => raw.to_ascii_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::{aligned_rows, same_message};

    const MSG: &str = "SIP/2.0 180 Ringing\r\n\
        Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
        Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK-0\r\n\
        To: <sip:b@192.0.2.2>;tag=t\r\n\
        Call-ID: c\r\n\
        CSeq: 1 INVITE\r\n\
        Content-Length: 3\r\n\r\nv=0";

    fn same(other: &str) -> bool {
        same_message(MSG.as_bytes(), other.as_bytes())
    }

    #[test]
    fn rows_of_different_names_in_another_order_are_the_same_message() {
        let reordered = "SIP/2.0 180 Ringing\r\n\
            Call-ID: c\r\n\
            Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
            Content-Length: 3\r\n\
            To: <sip:b@192.0.2.2>;tag=t\r\n\
            Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK-0\r\n\
            CSeq: 1 INVITE\r\n\r\nv=0";
        assert!(same(reordered));
    }

    /// A name's spelling is a byte of its row: another case or the compact
    /// form re-composes it, though it names the same header (RFC 3261 §7.3.3).
    #[test]
    fn a_name_in_another_case_or_its_compact_form_is_another_message() {
        assert!(!same(&MSG.replace("Call-ID: c", "i: c")));
        assert!(!same(&MSG.replace("To: <", "tO: <")));
    }

    /// The rows of one header keep their order across spellings: a `Via` row
    /// and a `v` row swapped is another message.
    #[test]
    fn two_spellings_of_one_header_swapped_are_another_message() {
        let mixed = MSG.replace("Via: SIP/2.0/UDP 192.0.2.9", "v: SIP/2.0/UDP 192.0.2.9");
        let swapped = "SIP/2.0 180 Ringing\r\n\
            v: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK-0\r\n\
            Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
            To: <sip:b@192.0.2.2>;tag=t\r\n\
            Call-ID: c\r\n\
            CSeq: 1 INVITE\r\n\
            Content-Length: 3\r\n\r\nv=0";
        assert!(!same_message(mixed.as_bytes(), swapped.as_bytes()));
        let in_order =
            mixed.replace("Call-ID: c\r\n", "").replace("Via: SIP", "Call-ID: c\r\nVia: SIP");
        assert!(same_message(mixed.as_bytes(), in_order.as_bytes()));
    }

    #[test]
    fn the_rows_of_one_name_keep_their_order() {
        let swapped = "SIP/2.0 180 Ringing\r\n\
            Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK-0\r\n\
            Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
            To: <sip:b@192.0.2.2>;tag=t\r\n\
            Call-ID: c\r\n\
            CSeq: 1 INVITE\r\n\
            Content-Length: 3\r\n\r\nv=0";
        assert!(!same(swapped));
    }

    #[test]
    fn a_value_compares_byte_for_byte() {
        assert!(!same(&MSG.replace("CSeq: 1 INVITE", "CSeq:  1 INVITE")));
        assert!(!same(&MSG.replace("CSeq: 1 INVITE", "CSeq: 1 invite")));
    }

    /// Only a name's case and compact form are read through: whitespace
    /// between the name and its colon is a byte of the row.
    #[test]
    fn whitespace_before_the_colon_is_another_message() {
        assert!(!same(&MSG.replace("CSeq: 1 INVITE", "CSeq : 1 INVITE")));
    }

    #[test]
    fn an_added_or_dropped_row_is_another_message() {
        assert!(!same(&MSG.replace("Call-ID: c\r\n", "Call-ID: c\r\nCall-Info: <x>\r\n")));
        assert!(!same(&MSG.replace("Call-ID: c\r\n", "")));
    }

    #[test]
    fn the_start_line_and_the_body_compare_byte_for_byte() {
        assert!(!same(&MSG.replace("180 Ringing", "180 ringing")));
        assert!(!same(&MSG.replace("v=0", "v=1")));
    }

    /// A continuation line is part of its row (RFC 3261 §7.3.1).
    #[test]
    fn a_folded_row_moves_with_its_continuation() {
        let folded =
            MSG.replace("To: <sip:b@192.0.2.2>;tag=t\r\n", "To: <sip:b@192.0.2.2>\r\n ;tag=t\r\n");
        let moved = folded.replace(
            "To: <sip:b@192.0.2.2>\r\n ;tag=t\r\nCall-ID: c\r\n",
            "Call-ID: c\r\nTo: <sip:b@192.0.2.2>\r\n ;tag=t\r\n",
        );
        assert_ne!(folded, moved);
        assert!(same_message(folded.as_bytes(), moved.as_bytes()));
        assert!(!same(&folded), "the fold is a byte of the value");
    }

    /// A header block held apart from its body compares by its rows, whether
    /// it kept the blank line or not; a head that kept it is not the same as
    /// one that did not.
    #[test]
    fn a_header_block_without_its_body_compares_by_its_rows() {
        let head = "SIP/2.0 180 Ringing\r\nTo: <sip:b@h>\r\nCall-ID: c\r\n";
        let reordered = "SIP/2.0 180 Ringing\r\nCall-ID: c\r\nTo: <sip:b@h>\r\n";
        assert!(same_message(head.as_bytes(), reordered.as_bytes()));
        let changed = reordered.replace("Call-ID: c", "Call-ID: d");
        assert!(!same_message(head.as_bytes(), changed.as_bytes()));
        let blank = format!("{reordered}\r\n");
        assert!(same_message(format!("{head}\r\n").as_bytes(), blank.as_bytes()));
        assert!(!same_message(head.as_bytes(), blank.as_bytes()));
    }

    fn aligned(copy: &str) -> String {
        String::from_utf8(aligned_rows(MSG.as_bytes(), copy.as_bytes()).unwrap()).unwrap()
    }

    /// The same message in another order comes back as the reference's
    /// bytes, interleaved rows of one name included.
    #[test]
    fn a_reordered_copy_aligns_to_the_references_bytes() {
        let reordered = "SIP/2.0 180 Ringing\r\n\
            Call-ID: c\r\n\
            Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n\
            Content-Length: 3\r\n\
            To: <sip:b@192.0.2.2>;tag=t\r\n\
            Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK-0\r\n\
            CSeq: 1 INVITE\r\n\r\nv=0";
        assert_eq!(aligned(reordered), MSG);
        let interleaved = MSG.replace("To: <sip:b@192.0.2.2>;tag=t\r\n", "").replace(
            "Via: SIP/2.0/UDP 192.0.2.9",
            "To: <sip:b@192.0.2.2>;tag=t\r\nVia: SIP/2.0/UDP 192.0.2.9",
        );
        let reference = interleaved.clone();
        let copy = MSG.to_string();
        let got = aligned_rows(reference.as_bytes(), copy.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), reference);
    }

    /// A copy that differs keeps its own bytes: the rows of one name stay in
    /// its order, a row the reference lacks follows the rest, a changed
    /// value stays changed.
    #[test]
    fn a_differing_copy_keeps_every_byte_of_its_own() {
        let swapped = MSG.replace("Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\n", "").replace(
            "CSeq: 1 INVITE\r\n",
            "CSeq: 2 INVITE\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nServer: s\r\n",
        );
        let got = aligned(&swapped);
        assert_eq!(got.len(), swapped.len());
        assert!(got.starts_with(
            "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK-0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nTo:"
        ));
        assert!(
            got.contains("CSeq: 2 INVITE\r\nContent-Length: 3\r\nServer: s\r\n\r\nv=0"),
            "{got}"
        );
    }
}
