//! The in-dialog probe: an OPTIONS marked with [`PROBE_HEADER`], whose
//! answerer echoes the mark in its 2xx. A strict probe holds the peer to have
//! taken it: a final that is not 2xx, or a 2xx without the echo (a relay
//! answering on the peer's behalf), fails the sender's actor. A lenient one
//! ([`probe_mark`] with `strict` false) takes any final but a 408, the
//! timeout of a request nothing answered (RFC 3261 §17.1.2.2). Either fails
//! its sender when the sender hangs up before its final arrived.

use std::collections::BTreeMap;

use sip_message::header::HeaderName;
use sip_message::{SipRequest, SipResponse};

use crate::StepError;

/// The header marking a probe; its value names the probe.
pub const PROBE_HEADER: &str = "X-Probe";

/// The suffix of a lenient probe's mark.
const ANY_FINAL: &str = ";any";

/// The header of probe `name`: strict, or lenient (any final answers it).
pub fn probe_mark(name: &str, strict: bool) -> (String, String) {
    let value = if strict { name.to_string() } else { format!("{name}{ANY_FINAL}") };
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

/// The probes one actor sent whose final has not reached it, by CSeq.
#[derive(Debug, Default)]
pub(super) struct Probes(BTreeMap<u32, String>);

impl Probes {
    /// Note `req`, just sent, when it is a probe.
    pub(super) fn sent(&mut self, req: &SipRequest) {
        if let Some(mark) = mark_of_request(req) {
            self.0.insert(req.cseq().seq(), mark);
        }
    }

    /// Judge `resp`, a final to one of this actor's in-dialog requests: the
    /// first final to a strict probe must be the peer's 2xx, echoing its mark,
    /// and to a lenient one any final but a 408.
    pub(super) fn answered(&mut self, who: &str, resp: &SipResponse) -> Result<(), StepError> {
        if resp.cseq().method().as_str() != "OPTIONS" {
            return Ok(());
        }
        let Some(mark) = self.0.remove(&resp.cseq().seq()) else { return Ok(()) };
        let lenient = mark.ends_with(ANY_FINAL);
        if lenient && resp.status() != 408 {
            return Ok(());
        }
        if lenient || !(200..300).contains(&resp.status()) {
            return Err(StepError::WrongStatus {
                who: who.to_string(),
                expected: 200,
                got: resp.status(),
                reason: format!("probe {mark}: {}", resp.reason()),
            });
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

    /// Fail when a probe this actor sent awaits its final as it hangs up.
    pub(super) fn none_unanswered(&self, who: &str) -> Result<(), StepError> {
        match self.0.values().next() {
            None => Ok(()),
            Some(mark) => Err(StepError::UnexpectedKind {
                who: who.to_string(),
                detail: format!("probe {mark} unanswered as its sender hung up"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use sip_message::parser::custom::CustomParser;
    use sip_message::{SipMessage, SipParser};

    use super::*;

    fn parse(text: &str) -> SipMessage {
        CustomParser::new().parse(text.replace('\n', "\r\n").as_bytes()).expect("parses")
    }

    fn options(mark: &str) -> SipRequest {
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

    fn answer(status: u16, echo: Option<&str>) -> SipResponse {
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
        let mut probes = Probes::default();
        probes.sent(&options(&mark));
        probes.answered("alice", resp)
    }

    /// A strict probe takes only the peer's echoing 2xx; a lenient one any
    /// final but a 408.
    #[test]
    fn a_probe_is_judged_by_its_kind() {
        assert!(judged(true, &answer(200, Some("alice-1"))).is_ok());
        assert!(judged(true, &answer(200, None)).is_err(), "no echo: the peer never took it");
        assert!(judged(true, &answer(486, Some("alice-1"))).is_err());
        assert!(judged(false, &answer(486, None)).is_ok());
        assert!(judged(false, &answer(200, None)).is_ok());
        assert!(judged(false, &answer(408, None)).is_err(), "a timeout fails a lenient probe");
    }

    /// A probe whose final has not arrived fails its sender's hang-up; its
    /// final clears it.
    #[test]
    fn a_probe_unanswered_at_the_hang_up_fails() {
        let mut probes = Probes::default();
        probes.sent(&options("alice-1"));
        assert!(probes.none_unanswered("alice").is_err());
        assert!(probes.answered("alice", &answer(200, Some("alice-1"))).is_ok());
        assert!(probes.none_unanswered("alice").is_ok());
    }
}
