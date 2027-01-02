//! The check of the User-to-User values, by a scan of its own that shares
//! nothing with the rewrite's ([`crate::uui::sites`]): wherever the
//! anonymised document writes the field's name and its `:`, or the name and a
//! `=`, the whole value behind it — to the end of its line, or of the URI
//! header or parameter it is — is cut at every `;` and `,`, and each piece
//! holds masks alone, states `encoding`, `purpose` or `content`, or says
//! numbers the run wrote under one of the readings a payload has: its own
//! characters, hex, base64.

use std::ops::Range;

use sip_message::param_codec::decode_param;

use crate::anonymize::Fakes;
use crate::encoded::Text;
use crate::model::Flows;
use crate::uui;

/// How many User-to-User values of `anonymised` no fake explains.
pub(super) fn unexplained(anonymised: &Flows, fakes: &Fakes) -> usize {
    let msgs = anonymised.legs.iter().flat_map(|leg| &leg.msgs);
    let left = |raw: Vec<u8>| {
        let values = values(&raw).into_iter();
        values.filter(|value| !explained(&raw[value.clone()], fakes)).count()
    };
    msgs.map(|msg| left(crate::model::wire(msg))).sum()
}

/// Where every User-to-User value of `raw` stands.
pub(super) fn values(raw: &[u8]) -> Vec<Range<usize>> {
    let text = raw.to_ascii_lowercase();
    let mut out = Vec::new();
    for at in 0..text.len() {
        let Some((mark, depth)) = name_at(&text[at..]) else { continue };
        let line = text[..at].iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
        let from = at + mark;
        let head = text[line..at].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
        let to = from + line_width(&text[from..]);
        let to = match text[from - 1] {
            b':' if head => to,
            b':' => continue,
            _ => from + width(&text[line..at], &text[from..to], depth),
        };
        out.push(from..to);
    }
    out
}

/// How wide the name that opens `text` is, its `:` or `=` included, and how
/// many times over that mark is escaped.
fn name_at(text: &[u8]) -> Option<(usize, usize)> {
    let mut rest = text.strip_prefix(b"user")?;
    for word in [b"to".as_slice(), b"user"] {
        let dash = rest.strip_prefix(b"-").or_else(|| Some(escaped(rest, &[b"2d"])?.0))?;
        rest = dash.strip_prefix(word)?;
    }
    let rest = rest.trim_ascii_start();
    let plain = rest.strip_prefix(b":").or_else(|| rest.strip_prefix(b"=")).map(|rest| (rest, 0));
    let (rest, depth) = plain.or_else(|| escaped(rest, &[b"3d"]))?;
    Some((text.len() - rest.len(), depth))
}

/// What follows the percent escape of one of `bytes` that opens `text`, and
/// how many times over it is escaped.
fn escaped<'a>(text: &'a [u8], bytes: &[&[u8]]) -> Option<(&'a [u8], usize)> {
    let mut rest = text.strip_prefix(b"%")?;
    for depth in 1.. {
        if let Some(rest) = bytes.iter().find_map(|hex| rest.strip_prefix(*hex)) {
            return Some((rest, depth));
        }
        rest = rest.strip_prefix(b"25")?;
    }
    None
}

/// How wide the line that opens `text` is, its folded lines included.
fn line_width(text: &[u8]) -> usize {
    let folded = |i: usize| matches!(text.get(i + 1), Some(b' ' | b'\t'));
    let ends = text.iter().enumerate().find(|&(i, b)| *b == b'\n' && !folded(i));
    ends.map_or(text.len(), |(i, _)| i)
}

/// How wide the value is that opens `rest`, the rest of its line, behind a
/// name written inside the line, `ahead` what the line writes before it, and
/// a mark escaped `depth` times over.
fn width(ahead: &[u8], rest: &[u8], depth: usize) -> usize {
    let prefix = ahead.iter().rev().take_while(|b| b.is_ascii_alphanumeric() || **b == b'-');
    let (opener, prefix) = ahead.split_at(ahead.len() - prefix.count());
    let escape = opener.ends_with(b"%")
        && prefix.chunks(2).find(|pair| *pair != b"25").is_some_and(|pair| pair == b"3b");
    let parameter = escape || (opener.ends_with(b";") && !opener.ends_with(b"&amp;"));
    let in_string = ahead.iter().filter(|b| **b == b'"').count() % 2 == 1;
    let line = rest.trim_ascii_end();
    let line = line.strip_suffix(b" sip/2.0").unwrap_or(line);
    let ends = |at: usize| match line[at] {
        b'&' | b'<' | b'>' => true,
        b';' | b'?' => parameter,
        b'%' => {
            let hex: &[&[u8]] = &[b"26", b"3c", b"3e", b"3b", b"3f"];
            let hex = if parameter { hex } else { &hex[..3] };
            escaped(&line[at..], hex).is_some_and(|(_, n)| n <= depth)
        }
        _ => false,
    };
    let mut at = 0;
    while at < line.len() && !ends(at) {
        at += match line[at] {
            b'"' if in_string => return at,
            b'"' => line[at + 1..].iter().position(|b| *b == b'"').map_or(1, |p| p + 2),
            _ => 1,
        };
    }
    at.min(line.len())
}

/// Whether every piece of `value`, all its escapes decoded, is a mask, one of
/// the three parameters a value keeps, or numbers the run wrote.
fn explained(value: &[u8], fakes: &Fakes) -> bool {
    let mut text = String::from_utf8_lossy(value).into_owned();
    loop {
        let decoded = decode_param(&text);
        if decoded == text {
            break;
        }
        text = decoded;
    }
    let blank = |c: char| c.is_ascii_whitespace() || c == '"';
    text.split([';', ',']).map(|piece| piece.trim_matches(blank)).all(|piece| {
        let masked =
            |b: u8| matches!(b, b'x' | b'0') || (b.is_ascii() && !b.is_ascii_alphanumeric());
        let readings =
            [Some(piece.as_bytes().to_vec()), uui::decode(piece), Text::of(piece).map(|t| t.text)];
        piece.bytes().all(masked)
            || standard(piece)
            || readings.iter().flatten().any(|said| numbers_of(said, fakes))
    })
}

/// Whether `piece` states one of the three parameters a value keeps, its
/// value a word of two digits at most.
fn standard(piece: &str) -> bool {
    piece.split_once('=').is_some_and(|(name, value)| {
        let word = value.trim().trim_matches('"');
        ["encoding", "purpose", "content"].contains(&name.trim().to_ascii_lowercase().as_str())
            && word.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            && word.matches(|c: char| c.is_ascii_digit()).count() <= 2
    })
}

/// Whether `said` is text without a letter, behind one discriminator byte at
/// most, whose every digit run is zeros or one the run wrote.
fn numbers_of(said: &[u8], fakes: &Fakes) -> bool {
    let printable = |b: &u8| (0x20..0x7f).contains(b);
    let body = match said {
        [first, rest @ ..] if !printable(first) => rest,
        _ => said,
    };
    !body.is_empty()
        && body.iter().all(|b| printable(b) && !b.is_ascii_alphabetic())
        && body
            .split(|b| !b.is_ascii_digit())
            .filter(|run| !run.is_empty())
            .all(|run| run.iter().all(|b| *b == b'0') || fakes.wrote_digits(run))
}
