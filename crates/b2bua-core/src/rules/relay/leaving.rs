//! What the session description seam is handed: who wrote a description the
//! stack sends ([`Author`]), and what leaves on a leg in one message
//! ([`Leaving`]).

use sip_message::header::MediaType;
use sip_message::SipHeader;

use super::body::{description_of, without_description_in};

/// Who wrote a description the stack sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Author<'a> {
    /// The peer of this leg.
    Leg(&'a str),
    /// This stack.
    Stack,
}

impl<'a> Author<'a> {
    /// The leg whose peer wrote the description; `None` for this stack.
    pub(super) fn leg(self) -> Option<&'a str> {
        match self {
            Self::Leg(leg) => Some(leg),
            Self::Stack => None,
        }
    }
}

impl<'a> From<&'a b2bua_sdk::model::BodyAuthor> for Author<'a> {
    fn from(author: &'a b2bua_sdk::model::BodyAuthor) -> Self {
        match author {
            b2bua_sdk::model::BodyAuthor::Stack => Self::Stack,
            b2bua_sdk::model::BodyAuthor::Leg(leg) => Self::Leg(leg),
        }
    }
}

/// What leaves on a leg in one message: its body, the body's media type, and
/// the header lines the message states beside it, among them those
/// describing the body (`Content-Disposition` and the other entity headers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaving {
    /// The body, byte for byte.
    pub body: Vec<u8>,
    /// Its media type; `None` where the message types none.
    pub content_type: Option<MediaType>,
    /// The lines the message states beside the body.
    pub headers: Vec<SipHeader>,
}

impl Leaving {
    /// `sdp`, a session description on its own: typed `application/sdp`, no
    /// line beside it.
    pub fn description(sdp: Vec<u8>) -> Self {
        Self { body: sdp, content_type: Some(super::body::sdp()), headers: Vec::new() }
    }

    /// The session description the body holds ([`super::body::description_in`]).
    pub(super) fn stated(&self) -> Option<&[u8]> {
        description_of(&self.body, self.content_type.as_ref(), &self.headers)
    }

    /// The body without its session description, the media type and the lines
    /// describing what is left ([`without_description_in`]).
    pub(super) fn without_description(self) -> Self {
        let (body, content_type, headers) =
            without_description_in(&self.body, self.content_type.as_ref(), self.headers);
        Self { body, content_type, headers }
    }
}
