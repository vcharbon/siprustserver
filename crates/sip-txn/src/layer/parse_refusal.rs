//! The owner's answer to a datagram the parser refused: the stateless 400,
//! 415 or 505 of [`crate::parse_refusal`] sent to the datagram's source, opening no
//! transaction, so every copy of the request is answered again; or nothing.
//! Each outcome is counted, a message dropped because nothing could answer it
//! logged too ([`UnreadWaves`]). The ACK to such an answer ends here.

use std::sync::atomic::Ordering::Relaxed;

use sip_message::{SipParseError, SipRequest};
use tokio::time::Instant;

use crate::parse_refusal::{refuse, ParseRefusal, ParseRefusalCap};
use crate::rng::IdGen;
use crate::StatelessTagger;

use super::home::{Arrival, Homes};
use super::owner::Owner;
use super::unread::UnreadWaves;

/// The owner's cap on its answers to refused requests that came by datagram, on a timeline starting
/// at `origin`; and the tagger deriving each answer's To-tag from the refused
/// request, so every copy draws the same tag (RFC 3261 §8.2.6.2); and the log of the
/// messages no answer could be built for.
pub(super) struct ParseRefusals {
    cap: ParseRefusalCap,
    unread: UnreadWaves,
    origin: Instant,
    tagger: StatelessTagger,
}

impl ParseRefusals {
    pub(super) fn new(id_gen: &IdGen) -> Self {
        Self {
            cap: ParseRefusalCap::new(std::time::Duration::ZERO),
            unread: UnreadWaves::new(),
            origin: Instant::now(),
            tagger: StatelessTagger::from_id_gen(id_gen),
        }
    }

    /// The To-tag of a stateless answer to `req`, which its ACK is known by.
    pub(super) fn tag_for(&self, req: &SipRequest) -> String {
        self.tagger.for_request(req)
    }
}

impl Owner {
    /// Answer the datagram from `src` the parser refused with `error`, or drop
    /// it, and count which, a drop logged. The 400 leaves from `home`, the one the datagram
    /// arrived on, and its Warning names that home.
    pub(super) async fn refuse_unparsed(
        &mut self,
        homes: &Homes,
        error: &SipParseError,
        (src, home): Arrival,
    ) {
        let Some(served) = homes.get(home) else { return };
        let refusals = &mut self.parse_refusals;
        let now = refusals.origin.elapsed();
        let agent = || served.agent(src);
        let cap = &mut refusals.cap;
        match refuse(error, src, &refusals.tagger, agent, || {
            served.is_over_streams() || cap.try_take(now)
        }) {
            ParseRefusal::Answer(response) => {
                let dest = self.back_to_sender(response.top_via(), src, home);
                self.send_uncounted((homes, home), response.image(), dest).await;
                self.metrics.parse_refusals_answered.fetch_add(1, Relaxed);
            }
            ParseRefusal::Capped => {
                self.metrics.parse_refusals_capped.fetch_add(1, Relaxed);
            }
            ParseRefusal::Dropped => {
                self.metrics.parse_errors.fetch_add(1, Relaxed);
                self.parse_refusals.unread.dropped(src, served.transport(), error);
            }
        }
    }

    /// Whether the ACK `ack` acknowledges the answer this owner gave a
    /// refused INVITE (§17.1.1.3).
    pub(super) fn acknowledges_parse_refusal(&self, ack: &SipRequest) -> bool {
        self.parse_refusals.tagger.acknowledges_own_final(ack)
    }
}
