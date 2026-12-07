//! The in-dialog probe: an OPTIONS marked with [`PROBE_HEADER`], whose
//! answerer echoes the mark in its 2xx. The sender holds the peer to have
//! taken it: a final that is not 2xx, or a 2xx without the echo (a relay
//! answering on the peer's behalf), fails the sender's actor.

use std::collections::BTreeMap;

use sip_message::header::HeaderName;
use sip_message::{SipRequest, SipResponse};

use crate::StepError;

/// The header marking a probe; its value names the probe.
pub const PROBE_HEADER: &str = "X-Probe";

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
    /// first final to a probe must be the peer's 2xx, echoing its mark.
    pub(super) fn answered(&mut self, who: &str, resp: &SipResponse) -> Result<(), StepError> {
        if resp.cseq().method().as_str() != "OPTIONS" {
            return Ok(());
        }
        let Some(mark) = self.0.remove(&resp.cseq().seq()) else { return Ok(()) };
        if !(200..300).contains(&resp.status()) {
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
}
