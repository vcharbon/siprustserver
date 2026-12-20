//! How many Refer-To values a request states (RFC 3515 §2.4.1): a REFER
//! carries exactly one, and its UAS answers 400 to one with none or several
//! (§2.4.2). A second Refer-To row is refused by the parser, as every
//! single-valued header stated twice is (RFC 3261 §7.3.1); several values in
//! one row, or none, reach the reader.

use crate::header::HeaderName;
use crate::parser::custom::structured_headers::top_level_comma_entries;
use crate::SipRequest;

/// The Refer-To values `req` states, over every row (compact `r` included),
/// each row split at its top-level commas (RFC 3261 §7.3.1): a comma inside
/// a quoted string or `<...>` is data. A value is counted whether or not its
/// reader accepts it.
pub fn refer_to_values(req: &SipRequest) -> usize {
    req.raw(HeaderName::ReferTo).map(|row| top_level_comma_entries(row).count()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::custom::CustomParser;
    use crate::{SipMessage, SipParser};

    /// A REFER carrying `rows` after its fixed lines.
    fn refer(rows: &str) -> SipRequest {
        let raw = format!(
            "REFER sip:b@192.0.2.20 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.10;branch=z9hG4bK-rt\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@192.0.2.10>;tag=a\r\n\
             To: <sip:b@192.0.2.20>;tag=b\r\n\
             Call-ID: refer-to-count\r\n\
             CSeq: 2 REFER\r\n\
             Contact: <sip:a@192.0.2.10>\r\n\
             {rows}Content-Length: 0\r\n\r\n"
        );
        match CustomParser::new().parse(raw.as_bytes()).expect("a REFER") {
            SipMessage::Request(r) => r,
            SipMessage::Response(_) => panic!("a request"),
        }
    }

    #[test]
    fn each_top_level_comma_counts_a_value() {
        let one = "Refer-To: <sip:c@192.0.2.30>\r\n";
        let compact = "r: <sip:c@192.0.2.30>\r\n";
        let comma_in_uri = "Refer-To: <sip:c@192.0.2.30?Replaces=x%3Bto-tag%3D1,2>\r\n";
        let quoted = "Refer-To: \"C, the third\" <sip:c@192.0.2.30>\r\n";
        let unreadable = "Refer-To: <sip:c@192.0.2.30\r\n";
        for rows in [one, compact, comma_in_uri, quoted, unreadable] {
            assert_eq!(refer_to_values(&refer(rows)), 1, "{rows:?}");
        }
        let two_in_a_row = "Refer-To: <sip:c@192.0.2.30>, <sip:d@192.0.2.40>\r\n";
        assert_eq!(refer_to_values(&refer(two_in_a_row)), 2);
        assert_eq!(refer_to_values(&refer("")), 0);
    }
}
