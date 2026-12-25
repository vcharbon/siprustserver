//! The latest session description a scripted party sent on each call, which
//! its next answer continues (RFC 3264 §8, [`Agent::answer_on`]).
//!
//! [`Agent::answer_on`]: super::Agent::answer_on

use std::collections::HashMap;
use std::sync::Mutex;

use sip_message::SipMessage;

use crate::actor::session::origin::split_origin;

/// The party's latest description per Call-ID, from every request and every
/// 1xx or 2xx it sent carrying one. An OPTIONS body describes capabilities,
/// not a session (RFC 3261 §11.2), and a failure's describes none (§21.4.26):
/// neither is recorded. A description under a `sess-version` below the
/// recorded one is a copy of an earlier message (a 2xx re-sent until its
/// ACK, RFC 3261 §13.3.1.4) and leaves the latest as it was.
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
        let Some(sdp) = sdp else { return };
        let text = String::from_utf8_lossy(sdp).into_owned();
        let mut calls = self.calls.lock().unwrap();
        let call_id = msg.call_id().as_str().to_string();
        let earlier = calls.get(&call_id).and_then(|before| {
            let (before, now) = (split_origin(before).0?, split_origin(&text).0?);
            Some(now < before)
        });
        if earlier != Some(true) {
            calls.insert(call_id, text);
        }
    }

    /// The latest description the party sent on `call_id`.
    pub(crate) fn latest(&self, call_id: &str) -> Option<String> {
        self.calls.lock().unwrap().get(call_id).cloned()
    }
}

#[cfg(test)]
mod tests;
