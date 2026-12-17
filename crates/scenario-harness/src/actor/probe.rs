//! The in-dialog probe: an OPTIONS marked with [`PROBE_HEADER`], whose
//! answerer echoes the mark in its 2xx. A probe passes on a 2xx alone: a
//! strict one also needs the echo, so a relay answering on the peer's behalf
//! fails it, and a lenient one ([`probe_mark`] with `strict` false) needs
//! none. Any other final, a 408 among them, fails its sender's actor, as
//! does its sender's hang-up before its final arrived
//! ([`super::side_acts`]).

use sip_message::header::HeaderName;
use sip_message::{SipRequest, SipResponse};

use crate::StepError;

/// The header marking a probe; its value names the probe.
pub const PROBE_HEADER: &str = "X-Probe";

/// The suffix of a lenient probe's mark: no echo needed.
const LENIENT: &str = ";any";

/// The header of probe `name`: strict, or lenient (a 2xx with no echo
/// passes it).
pub fn probe_mark(name: &str, strict: bool) -> (String, String) {
    let value = if strict { name.to_string() } else { format!("{name}{LENIENT}") };
    (PROBE_HEADER.to_string(), value)
}

/// The probe `req` is, `None` when unmarked.
pub(super) fn mark_of_request(req: &SipRequest) -> Option<String> {
    req.raw(HeaderName::from(PROBE_HEADER)).next().map(str::to_string)
}

/// The probe mark `resp` echoes, `None` when it echoes none.
fn mark_of_response(resp: &SipResponse) -> Option<String> {
    resp.raw(HeaderName::from(PROBE_HEADER)).next().map(str::to_string)
}

/// Judge `resp`, the first final to probe `mark` that `who` sent: a 2xx,
/// echoing the mark unless the probe is lenient.
pub(super) fn judge(who: &str, mark: &str, resp: &SipResponse) -> Result<(), StepError> {
    if !(200..300).contains(&resp.status()) {
        return Err(StepError::WrongStatus {
            who: who.to_string(),
            expected: 200,
            got: resp.status(),
            reason: format!("probe {mark}: {}", resp.reason()),
        });
    }
    if mark.ends_with(LENIENT) {
        return Ok(());
    }
    match mark_of_response(resp) {
        Some(echo) if echo == mark => Ok(()),
        echo => Err(StepError::UnexpectedKind {
            who: who.to_string(),
            detail: format!(
                "probe {mark} answered {} without the peer's echo (got {echo:?}): \
                 the peer never took it",
                resp.status()
            ),
        }),
    }
}

#[cfg(test)]
pub(in crate::actor) mod tests {
    use sip_message::parser::custom::CustomParser;
    use sip_message::{SipMessage, SipParser};

    use super::*;

    fn parse(text: &str) -> SipMessage {
        CustomParser::new().parse(text.replace('\n', "\r\n").as_bytes()).expect("parses")
    }

    pub(in crate::actor) fn options(mark: &str) -> SipRequest {
        let text = format!(
            "OPTIONS sip:bob@192.0.2.2 SIP/2.0\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\n\
             From: <sip:alice@192.0.2.1>;tag=a\nTo: <sip:bob@192.0.2.2>;tag=b\nCall-ID: c\n\
             CSeq: 2 OPTIONS\nMax-Forwards: 70\n{PROBE_HEADER}: {mark}\nContent-Length: 0\n\n"
        );
        match parse(&text) {
            SipMessage::Request(r) => r,
            SipMessage::Response(_) => unreachable!(),
        }
    }

    pub(in crate::actor) fn answer(status: u16, echo: Option<&str>) -> SipResponse {
        let echo = echo.map(|e| format!("{PROBE_HEADER}: {e}\n")).unwrap_or_default();
        let text = format!(
            "SIP/2.0 {status} Answer\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\n\
             From: <sip:alice@192.0.2.1>;tag=a\nTo: <sip:bob@192.0.2.2>;tag=b\nCall-ID: c\n\
             CSeq: 2 OPTIONS\n{echo}Content-Length: 0\n\n"
        );
        match parse(&text) {
            SipMessage::Response(r) => r,
            SipMessage::Request(_) => unreachable!(),
        }
    }

    fn judged(strict: bool, resp: &SipResponse) -> Result<(), StepError> {
        let (_, mark) = probe_mark("alice-1", strict);
        assert_eq!(mark_of_request(&options(&mark)).as_deref(), Some(mark.as_str()));
        judge("alice", &mark, resp)
    }

    /// A probe passes on a 2xx alone: a strict one needs the peer's echo
    /// too, a lenient one none; any other final fails either.
    #[test]
    fn a_probe_is_judged_by_its_kind() {
        assert!(judged(true, &answer(200, Some("alice-1"))).is_ok());
        assert!(judged(true, &answer(200, None)).is_err(), "no echo: the peer never took it");
        assert!(judged(true, &answer(486, Some("alice-1"))).is_err());
        assert!(judged(false, &answer(200, None)).is_ok());
        assert!(judged(false, &answer(486, None)).is_err(), "a lenient probe needs a 2xx");
        assert!(judged(false, &answer(408, None)).is_err(), "a timeout fails a lenient probe");
    }
}
