//! The integration tests of `media-signalling`: a session's offers and
//! answers, a refused re-offer, its end, sessions kept apart by their key,
//! the early dialogs of a forked INVITE, an answer refusing the audio
//! stream, and a call's packets judged against what its SIP negotiated.

mod early;
mod judged;
mod lost_place;
mod refused;
mod sessions;
