//! How long the parser measures a header line: the one measure its bounds on a
//! line (`SipParserLimits::max_header_length`, the first-ingress
//! `header_length`) are held to, and the one a writer holds a line it writes
//! to, so what it writes reads at the next hop.

use super::custom::compact_forms::expanded_name;

/// The length of the header line `name: value` as the parser measures it: the
/// name in its long form (a compact name, RFC 3261 §7.3.3, expanded), `": "`,
/// and the value with the SP and HTAB at its edges trimmed, and nothing else
/// (§25.1): a value edged with other white space is measured with it.
pub fn header_line_length(name: &str, value: &str) -> usize {
    let value = crate::whitespace::trim(value);
    expanded_name(name).len().saturating_add(2).saturating_add(value.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CustomParser, SipParser, SipParserLimits};

    /// An OPTIONS carrying `line`, read under a line bound of `bound`.
    fn reads(line: &str, bound: usize) -> bool {
        let raw = format!(
            "OPTIONS sip:b@192.0.2.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-1\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@192.0.2.2>;tag=a\r\n\
             To: <sip:b@192.0.2.1>\r\n\
             Call-ID: c@192.0.2.2\r\n\
             CSeq: 1 OPTIONS\r\n\
             {line}\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let limits = SipParserLimits { max_header_length: bound, ..SipParserLimits::DEFAULT };
        CustomParser::ingress(limits).parse(raw.as_bytes()).is_ok()
    }

    /// The parser reads a line at its measure and refuses it one byte under:
    /// a compact name counted in its long form, SP and HTAB at the value's
    /// edges trimmed, other white space counted. Each line is longer than
    /// every other line of the message.
    #[test]
    fn the_parser_reads_a_line_at_its_measure_and_not_under() {
        let core = "v".repeat(200);
        let cases = [
            ("X-A", format!("  {core}\t")),
            ("s", core.clone()),
            ("Subject", format!("{core} \u{a0}\u{a0}")),
            ("X-A", format!("\u{3000}{core}\u{85}")),
        ];
        for (name, value) in &cases {
            let measure = header_line_length(name, value);
            let line = format!("{name}: {value}");
            assert!(reads(&line, measure), "{name:?} {value:?} reads at {measure}");
            assert!(!reads(&line, measure - 1), "{name:?} {value:?} refused at {}", measure - 1);
        }
        assert_eq!(header_line_length("s", "x"), "Subject: x".len());
        assert_eq!(header_line_length("X-A", " \tx\t "), "X-A: x".len());
    }
}
