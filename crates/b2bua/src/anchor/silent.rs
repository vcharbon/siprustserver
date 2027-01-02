//! A relay session told silent: the internal event that asks the router whether
//! a call owns it ([`session_silent`]). Its topic is its own and no rule
//! matches it: silence ends no call.

use b2bua_sdk::event::CallEvent;

const TOPIC: &str = "relay-session-silent";

/// The event that tells the worker's calls that the relay holds `session`,
/// silent; `None` for a name that is no incarnation (`{call_ref}#{mark}`).
pub fn session_silent(session: &str) -> Option<CallEvent> {
    let (call_ref, _mark) = session.rsplit_once('#')?;
    Some(CallEvent::InternalEvent {
        call_ref: call_ref.to_string(),
        topic: TOPIC.to_string(),
        outcome: String::new(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: Some(session.to_string()),
    })
}

/// Whether `event` tells a relay session silent.
pub(crate) fn is_silent(event: &CallEvent) -> bool {
    matches!(event, CallEvent::InternalEvent { topic, .. } if topic == TOPIC)
}

/// The session `event` tells silent; `None` for one that names none, and for
/// any other event.
pub(crate) fn of(event: &CallEvent) -> Option<&str> {
    let CallEvent::InternalEvent { incarnation, .. } = event else { return None };
    incarnation.as_deref().filter(|_| is_silent(event))
}
