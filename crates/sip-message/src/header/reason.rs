//! [`Reason`] (RFC 3326): the protocol and cause a `BYE` or `CANCEL` states.

use crate::parser::custom::structured_headers::top_level_comma_entries;
use crate::sip_str::SipStr;

use super::aliases::Reason;
use super::value::HeaderValue;

/// The RFC 3326 §2 protocol token of an ITU-T Q.850 cause.
pub const Q850: &str = "Q.850";

impl Reason {
    /// The protocol the value states: `SIP`, `Q.850`, or an extension token.
    pub fn protocol(&self) -> &str {
        self.token()
    }

    /// The `cause` the value states (RFC 3326 §2, `1*DIGIT`) as a number;
    /// `None` when it states none, one that is not decimal, or one past `u16`.
    pub fn cause(&self) -> Option<u16> {
        let digits = self.param("cause")?.as_str()?;
        digits.bytes().all(|b| b.is_ascii_digit()).then(|| digits.parse().ok())?
    }
}

/// The first of `reasons` naming `protocol`, matched case-insensitively
/// (RFC 3326 §2 allows one value per protocol).
pub fn reason_for<'a>(reasons: &'a [Reason], protocol: &str) -> Option<&'a Reason> {
    reasons.iter().find(|r| r.is(protocol))
}

/// The cause key of a message's `Reason` header `lines` (in wire order):
/// its first value alone, restated `<protocol>;cause=<n>` with the protocol
/// token lowercased and the cause as a number (`q.850;cause=34`,
/// `sip;cause=503`). `None` when that first value does not read, states no
/// decimal cause, or names a protocol outside `[a-z0-9.+-]+` (a token's other
/// characters have no place in a key): a later value never stands in for it.
pub fn cause_key(lines: impl IntoIterator<Item = SipStr>) -> Option<String> {
    let line = lines.into_iter().next()?;
    let first = top_level_comma_entries(line.as_str()).next()?;
    let reason = Reason::parse(&line.reslice(first)).ok()?;
    let protocol = reason.protocol().to_ascii_lowercase();
    let keyable = !protocol.is_empty()
        && protocol.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    keyable.then(|| reason.cause().map(|cause| format!("{protocol};cause={cause}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(raw: &str) -> Reason {
        Reason::parse(&SipStr::owned(raw)).unwrap()
    }

    #[test]
    fn a_reason_reads_its_protocol_and_cause() {
        let r = reason("Q.850;cause=16;text=\"Terminated\"");
        assert_eq!(r.protocol(), "Q.850");
        assert_eq!(r.cause(), Some(16));
        let sip = reason("SIP;cause=200;text=\"Call completed elsewhere\"");
        assert_eq!((sip.protocol(), sip.cause()), ("SIP", Some(200)));
    }

    /// The grammar's LWS around `;` and `=` (RFC 3261 §25.1 SEMI, EQUAL) reads
    /// as the same cause, and so do leading zeros.
    #[test]
    fn spacing_and_leading_zeros_read_the_same_cause() {
        for raw in ["Q.850 ;cause=16", "Q.850; cause=16", "Q.850;cause = 16", "q.850;cause=016"] {
            let reasons = [reason(raw)];
            assert_eq!(reason_for(&reasons, Q850).and_then(Reason::cause), Some(16), "{raw:?}");
        }
    }

    #[test]
    fn a_value_without_a_decimal_cause_states_none() {
        assert_eq!(reason("SIP;text=\"Call terminated\"").cause(), None);
        assert_eq!(reason("Q.850;cause").cause(), None);
        assert_eq!(reason("Q.850;cause=abc").cause(), None);
        assert_eq!(reason("Q.850;cause=+16").cause(), None, "a sign is no digit");
        assert_eq!(reason("Q.850;cause=99999999").cause(), None, "past u16");
    }

    /// Several values (one per protocol) are read by protocol, never by position.
    #[test]
    fn the_value_is_the_one_stated_for_the_protocol() {
        let both = [reason("SIP;cause=600"), reason("Q.850;cause=17")];
        assert_eq!(reason_for(&both, Q850).and_then(Reason::cause), Some(17));
        assert_eq!(reason_for(&both, "SIP").and_then(Reason::cause), Some(600));
        assert!(reason_for(&both[..1], Q850).is_none(), "no Q.850 value");
    }

    /// The first value keys the cause, leading zeros dropped; a first value
    /// with no decimal cause keys nothing, whatever follows.
    #[test]
    fn the_first_value_keys_the_cause() {
        let key = |lines: &[&str]| cause_key(lines.iter().map(|l| SipStr::owned(l)));
        assert_eq!(
            key(&["SIP;cause=503;text=\"x\"", "Q.850;cause=34"]).as_deref(),
            Some("sip;cause=503")
        );
        assert_eq!(key(&["Q.850 ;cause=034;text=\"y\""]).as_deref(), Some("q.850;cause=34"));
        assert_eq!(key(&["Q.850;cause=17, SIP;cause=486"]).as_deref(), Some("q.850;cause=17"));
        assert_eq!(key(&["SIP;text=\"z\"", "Q.850;cause=16"]), None, "no cause in the first value");
        assert_eq!(key(&[";cause=1", "Q.850;cause=16"]), None, "a first value that does not read");
        assert_eq!(key(&[]), None);
    }

    /// A protocol token holding a character the key's grammar has no place
    /// for (`!`, `%`, `*`, `_`, `` ` ``, `'`, `~` are token characters) keys
    /// nothing.
    #[test]
    fn a_protocol_outside_the_key_grammar_keys_nothing() {
        for raw in ["X_Proto;cause=1", "Q*850;cause=2", "a~b;cause=3"] {
            assert_eq!(cause_key([SipStr::owned(raw)]), None, "{raw}");
        }
        assert_eq!(
            cause_key([SipStr::owned("X-Proto+1.0;cause=9")]).as_deref(),
            Some("x-proto+1.0;cause=9")
        );
    }
}
