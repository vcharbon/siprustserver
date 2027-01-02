//! The NG protocol's codec, frame, requests, replies, description and
//! cookies, and the relay's callback, each against bytes written out in
//! full; the readers' no-panic lane; the double of the relay.

mod bencode;
mod callback;
mod cookies;
mod description;
mod double;
mod frame;
mod heard;
mod no_panic_lane;
mod replies;
mod requests;
mod secured;
mod webrtc;
