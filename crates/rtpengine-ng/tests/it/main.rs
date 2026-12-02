//! The NG protocol's codec, frame, requests, replies, description and
//! cookies, each against bytes written out in full; the replies' no-panic
//! lane.

mod bencode;
mod cookies;
mod description;
mod frame;
mod no_panic_lane;
mod replies;
mod requests;
