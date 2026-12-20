//! The latest session description a scripted party sent on each call, which
//! its next answer continues (RFC 3264 §8, [`Agent::answer_on`]).
//!
//! [`Agent::answer_on`]: super::Agent::answer_on

use std::collections::HashMap;
use std::sync::Mutex;

use sip_message::SipMessage;

/// The party's latest description per Call-ID, from every request and every
/// 1xx or 2xx it sent carrying one. An OPTIONS body describes capabilities,
/// not a session (RFC 3261 §11.2), and a failure's describes none (§21.4.26):
/// neither is recorded.
#[derive(Debug, Default)]
pub(crate) struct SentSessions {
    calls: Mutex<HashMap<String, String>>,
}

impl SentSessions {
    /// Record `msg`, sent by the party, where it describes the session.
    pub(crate) fn note(&self, msg: &SipMessage) {
        let sdp = match msg {
            SipMessage::Request(r) if r.method().as_str() != "OPTIONS" => r.sdp(),
            SipMessage::Response(r)
                if r.status() < 300 && r.cseq().method().as_str() != "OPTIONS" =>
            {
                r.sdp()
            }
            _ => None,
        };
        if let Some(sdp) = sdp {
            let text = String::from_utf8_lossy(sdp).into_owned();
            self.calls.lock().unwrap().insert(msg.call_id().as_str().to_string(), text);
        }
    }

    /// The latest description the party sent on `call_id`.
    pub(crate) fn latest(&self, call_id: &str) -> Option<String> {
        self.calls.lock().unwrap().get(call_id).cloned()
    }
}
