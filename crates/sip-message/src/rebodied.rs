//! A message's bytes with another body: its head as written, line for line,
//! but the `Content-Length` it states ([`rebodied`]), and where that body
//! stands ([`body_of`]).

use crate::header::HeaderName;
use crate::parser::custom::scanner::header_block;
use crate::whitespace::{is_wsp, trim_bytes};

/// What follows the blank line that ends the head of `image`, a message's
/// bytes; `None` where none does.
pub fn body_of(image: &[u8]) -> Option<&[u8]> {
    image.get(head_of(image)?.len()..)
}

fn head_of(image: &[u8]) -> Option<&[u8]> {
    let head = image.get(..header_block(image).ok()?.end)?;
    [&b"\r\n\r\n"[..], b"\n\n", b"\r\r"].iter().any(|end| head.ends_with(end)).then_some(head)
}

/// `image`, a message's bytes, with `body` in place of what follows its
/// blank line, its `Content-Length`, where it states one, restated. `None`
/// where no blank line ends its head.
pub fn rebodied(image: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let head = head_of(image)?;
    let mut out = Vec::with_capacity(image.len().saturating_add(body.len()));
    let mut in_length = false;
    for line in head.split_inclusive(|byte| *byte == b'\n') {
        if line.first().is_some_and(|byte| is_wsp(*byte)) {
            if !in_length {
                out.extend_from_slice(line);
            }
            continue;
        }
        in_length = states_length(line);
        if in_length {
            let name = line.split(|byte| *byte == b':').next().unwrap_or_default();
            out.extend_from_slice(name);
            out.extend_from_slice(format!(": {}\r\n", body.len()).as_bytes());
        } else {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    Some(out)
}

/// Whether the header line `line` is a `Content-Length`, in its compact form
/// too.
fn states_length(line: &[u8]) -> bool {
    let Some(at) = line.iter().position(|byte| *byte == b':') else { return false };
    let name = trim_bytes(line.get(..at).unwrap_or_default());
    std::str::from_utf8(name).is_ok_and(|name| HeaderName::ContentLength.matches(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_body(image: &str, body: &str) -> Option<String> {
        rebodied(image.as_bytes(), body.as_bytes()).map(|out| String::from_utf8(out).unwrap())
    }

    #[test]
    fn the_length_is_restated_and_every_other_byte_of_the_head_stays() {
        let head = "INFO sip:1555@192.0.2.1 SIP/2.0\r\nSubject:  a\r\n  b\r\n";
        for (stated, restated) in [
            ("Content-Length: 4\r\n", "Content-Length: 11\r\n"),
            ("l:4\r\n", "l: 11\r\n"),
            ("CONTENT-LENGTH :\r\n  4\r\n", "CONTENT-LENGTH : 11\r\n"),
            ("", ""),
        ] {
            let image = format!("{head}{stated}X-Last: 1\r\n\r\nbody");
            let want = format!("{head}{restated}X-Last: 1\r\n\r\nlonger body");
            assert_eq!(with_body(&image, "longer body"), Some(want), "{stated:?}");
        }
    }

    #[test]
    fn a_head_with_no_end_has_no_body_to_replace() {
        assert_eq!(with_body("INFO sip:1555@192.0.2.1 SIP/2.0\r\nl: 4\r\n", "body"), None);
    }
}
