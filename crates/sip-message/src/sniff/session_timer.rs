//! The RFC 4028 rows of a datagram: the session interval it asks in
//! `Session-Expires` (compact `x`) and the floor it states in `Min-SE`.

use super::header_rows_compact;
use crate::header::{HeaderValue, MinSe, SessionExpires};
use crate::sip_str::SipStr;

/// One `Session-Expires` or `Min-SE` row: as its sender wrote it, and its
/// delta-seconds where the header's reader accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntervalRow {
    pub row: String,
    pub seconds: Option<u32>,
}

/// The first `Session-Expires` row of `raw` (RFC 4028 §4), or `None`.
pub fn session_expires(raw: &[u8]) -> Option<IntervalRow> {
    let row = header_rows_compact(raw, "session-expires").into_iter().next()?;
    let seconds =
        SessionExpires::parse(&SipStr::owned(&row)).ok().and_then(|s| s.token().parse().ok());
    Some(IntervalRow { row, seconds })
}

/// The first `Min-SE` row of `raw` (RFC 4028 §5), or `None`.
pub fn min_se(raw: &[u8]) -> Option<IntervalRow> {
    let row = header_rows_compact(raw, "min-se").into_iter().next()?;
    let seconds = MinSe::parse(&SipStr::owned(&row)).ok().map(|m| m.value());
    Some(IntervalRow { row, seconds })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rows_read_their_seconds_in_either_spelling() {
        let raw = b"INVITE sip:b@h SIP/2.0\r\nx: 60;refresher=uac\r\nMin-SE: 90\r\n\r\n";
        assert_eq!(
            session_expires(raw),
            Some(IntervalRow { row: "60;refresher=uac".into(), seconds: Some(60) })
        );
        assert_eq!(min_se(raw), Some(IntervalRow { row: "90".into(), seconds: Some(90) }));
        let bad = b"INVITE sip:b@h SIP/2.0\r\nSession-Expires: soon\r\n\r\n";
        assert_eq!(session_expires(bad).and_then(|r| r.seconds), None);
        assert!(session_expires(bad).is_some(), "an unreadable row is still a row");
        assert_eq!(min_se(bad), None);
    }
}
