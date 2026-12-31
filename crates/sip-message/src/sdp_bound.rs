//! The bound on a session description this stack takes (ADR-0001): what a
//! party states in one is read, held and laid onto the other side's by the
//! media section and by the line, so both are counted before any reader
//! takes it. The count is one pass over the bytes.

use std::fmt;

/// What a session description may hold: values far above a real one's, a
/// session of audio, video, text and data each offered several ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptionBound {
    /// Max media sections (`m=` lines), rejected ones included.
    pub media: usize,
    /// Max lines.
    pub lines: usize,
    /// Max bytes of one line, its CRLF or LF left out.
    pub line_bytes: usize,
}

/// The part of a [`DescriptionBound`] a description passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastDescription {
    /// Its media sections.
    Media,
    /// Its lines.
    Lines,
    /// The length of one of its lines.
    LineBytes,
}

impl DescriptionBound {
    /// The bound every description is held to.
    pub const DEFAULT: DescriptionBound =
        DescriptionBound { media: 64, lines: 1024, line_bytes: 2048 };

    /// The part of the bound `description` passes, the first met reading it
    /// from its start; `None` where it fits.
    pub fn past(&self, description: &[u8]) -> Option<PastDescription> {
        let (mut media, mut lines) = (0, 0);
        for line in description.split_inclusive(|&b| b == b'\n') {
            lines += 1;
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            media += usize::from(line.starts_with(b"m="));
            if lines > self.lines {
                return Some(PastDescription::Lines);
            }
            if media > self.media {
                return Some(PastDescription::Media);
            }
            if line.len() > self.line_bytes {
                return Some(PastDescription::LineBytes);
            }
        }
        None
    }
}

impl PastDescription {
    /// Every part, in the order a counter lists them.
    pub const ALL: [PastDescription; 3] =
        [PastDescription::Media, PastDescription::Lines, PastDescription::LineBytes];

    /// The part's metric label.
    pub fn label(self) -> &'static str {
        match self {
            PastDescription::Media => "media",
            PastDescription::Lines => "lines",
            PastDescription::LineBytes => "line_bytes",
        }
    }
}

/// What the refusal of the description says of it, naming the value of
/// [`DescriptionBound::DEFAULT`] it passes.
impl fmt::Display for PastDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bound = DescriptionBound::DEFAULT;
        match self {
            PastDescription::Media => {
                write!(f, "session description over {} media sections", bound.media)
            }
            PastDescription::Lines => write!(f, "session description over {} lines", bound.lines),
            PastDescription::LineBytes => {
                write!(f, "session description line over {} bytes", bound.line_bytes)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: DescriptionBound = DescriptionBound { media: 2, lines: 4, line_bytes: 8 };

    #[test]
    fn a_description_at_every_bound_fits_under_either_line_ending() {
        for body in ["v=0\r\nm=a\r\nm=b\r\na=123456\r\n", "v=0\nm=a\nm=b\na=123456\n", "", "\r\n"] {
            assert_eq!(SMALL.past(body.as_bytes()), None, "{body:?}");
        }
    }

    #[test]
    fn one_past_a_bound_is_named_by_it() {
        let cases = [
            ("m=a\r\nm=b\r\nm=c\r\n", PastDescription::Media),
            ("a\r\n\r\nb\r\nc\r\nd", PastDescription::Lines),
            ("v=0\r\na=1234567\r\n", PastDescription::LineBytes),
            ("a=1234567", PastDescription::LineBytes),
        ];
        for (body, past) in cases {
            assert_eq!(SMALL.past(body.as_bytes()), Some(past), "{body:?}");
        }
    }

    #[test]
    fn each_part_says_its_value() {
        let said = PastDescription::ALL.map(|p| p.to_string());
        assert_eq!(
            said,
            [
                "session description over 64 media sections",
                "session description over 1024 lines",
                "session description line over 2048 bytes",
            ]
        );
    }
}
