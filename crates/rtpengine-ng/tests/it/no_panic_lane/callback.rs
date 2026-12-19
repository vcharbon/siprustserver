//! The callback lane and its fuzz target: a body read as the listener
//! reads the relay's callback ([`case`]), and one body per form the relay
//! writes ([`seeds`]), its names fictitious.

use rtpengine_ng::callback::{self, CallbackError, MAX_NAME, PREFIX, SUFFIX};

/// What the reader gave of one body: the session it names, owned.
pub fn case(body: &[u8]) -> Result<String, CallbackError> {
    callback::session_of(body).map(str::to_owned)
}

/// Whether a session `body` names, if it names one, is at most the longest
/// name and, framed again, is `body`.
pub fn framed_again(body: &[u8]) -> bool {
    match case(body) {
        Ok(session) => {
            let framed = [PREFIX, session.as_bytes(), SUFFIX].concat();
            framed == body && session.len() <= MAX_NAME
        }
        Err(_) => true,
    }
}

/// One seed: a stable name, its body, and the session it names.
pub struct Seed {
    pub name: &'static str,
    pub body: Vec<u8>,
    pub session: &'static str,
}

fn seed(name: &'static str, session: &'static str) -> Seed {
    Seed { name, body: [PREFIX, session.as_bytes(), SUFFIX].concat(), session }
}

/// Every seed: a plain session name, one holding markup and the suffix
/// itself, one naming an IPv6 host, one of one byte.
pub fn seeds() -> Vec<Seed> {
    vec![
        seed("plain", "w1|7f3c91@host.example.net|9921#q2w8e5r1"),
        seed("markup", "w1|a</string></value>&\"c'@host.example.net|t<1>#z9y8x7w6"),
        seed("ipv6-host", "w1|e1@[2001:db8::7]|ab12#u7i8o9p0"),
        seed("one-byte", "n"),
    ]
}
