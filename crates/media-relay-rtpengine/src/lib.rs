//! media-relay-rtpengine — an rtpengine relay as the B2BUA's media port
//! ([`b2bua::anchor::AnchorPort`]), over the relay's NG control protocol on
//! UDP ([`rtpengine_ng`]), through `sip-net`'s network seam.
//!
//! [`RtpenginePort`] maps each command to the relay's requests and each
//! reply to the port's answer; [`Settings`] states the relay and the bounds.
//! Each request is sent under one cookie, again after each wait of the
//! settings' schedule while no reply came; a command is answered
//! unreachable past its bound, and an opening waits as long as it is
//! awaited, so the relay's silence, or a reply that is no reply of the
//! opening, is never answered as a refusal. A retry
//! of a command equal to one not yet settled is sent under its cookie
//! again, so the relay answers it from its cache; any other command gets a
//! new cookie. A reply is read only from the control address and under the
//! cookie of a request awaiting one; every other datagram is dropped and
//! counted ([`PortCounters`]). The task reading the replies is supervised
//! (ADR-0051 §5): a panic of one datagram's dispatch drops that datagram,
//! counted, and a run that panics is made again, counted in [`RESTARTS`];
//! the requests it left waiting keep their place, and replies queue on the
//! endpoint meanwhile. When the endpoint closes, the reader ends and the
//! port fails closed: every command is unreachable and every opening
//! refused at once, logged once and counted.
//!
//! A side is secured by SDES (RFC 4568), ended at the relay, its keys drawn
//! by it: what the relay grants is held to what was asked, and every reply
//! after to what was granted. No key shows in a log, an error or a `Debug`,
//! and the port's own copies are wiped on drop; the network seam's buffers
//! are not, and the control network carries each key in the clear.
//!
//! [`NoticeListener`] hears the relay's callback when it lets a session go
//! on its own timer, on the host's HTTP transport seam (`http-net`): it
//! answers every request at once, takes a callback only from a listed
//! source, reads its body by its frame, and queues the session's name; a
//! task asks the relay of each name queued, and delivers to the worker's
//! notice inbox only a session the relay answers it holds no more. The
//! port states the listener's address on every `offer` and `answer`
//! ([`Settings::callback`]).

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod channel;
mod confirm;
mod counters;
mod listener;
mod notice_counters;
mod port;
mod release;
mod secured;
mod sessions;
mod settings;
mod supervise;

pub use counters::PortCounters;
pub use listener::{NoticeListener, NoticeSettings};
pub use notice_counters::{NoticeCounters, NoticeReader};
pub use port::{Queried, RtpenginePort, StartError};
pub use rtpengine_ng::callback::MAX_NAME;
pub use rtpengine_ng::reply::{Count, Statistics, TagStatistics};
pub use settings::{Settings, REPLY_CACHE};
pub use supervise::{CONFIRMER, READER, RESTARTS, TASKS};
