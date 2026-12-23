//! What a seed needs of the bytes a record keeps: a copy holding an image one of
//! its seeds names that does not read cannot serve the transactions its record
//! names (ADR-0052 §11). A held CANCEL is the exception: one that does not
//! read is rebuilt from its INVITE, counted, and the INVITE's seed stands.

use call::Call;
use sip_message::{read_stored, Method, SipMessage, SipRequest};

use super::given_up_dialled::given_up_seeds;
use super::rejected_dialled::rejected_dialled_reading;
use super::seeds::{answered_reading, seeds_reading};

/// What the reads of a seed's image met: the first refusal, and how many
/// held CANCELs did not read and were rebuilt.
#[derive(Default)]
pub(super) struct ImageReads {
    refusal: std::cell::Cell<Option<String>>,
    cancels_rebuilt: std::cell::Cell<u64>,
}

impl ImageReads {
    /// The message `image` holds; a refusal is kept and reads as none.
    pub(super) fn read(&self, image: &[u8]) -> Option<SipMessage> {
        match read_stored(image) {
            Ok(message) => Some(message),
            Err(refused) => {
                let first = self.refusal.take();
                self.refusal.set(first.or(Some(refused.reason)));
                None
            }
        }
    }

    /// The CANCEL `image` holds; `None`, counted and no refusal kept, where
    /// it holds none: the CANCEL is rebuilt from its INVITE instead.
    pub(super) fn held_cancel(&self, image: &[u8]) -> Option<SipRequest> {
        let cancel = match read_stored(image) {
            Ok(SipMessage::Request(r)) if *r.method() == Method::Cancel => Some(r),
            _ => None,
        };
        if cancel.is_none() {
            self.cancels_rebuilt.set(self.cancels_rebuilt.get().saturating_add(1));
        }
        cancel
    }

    /// How many held CANCELs did not read.
    pub(super) fn cancels_rebuilt(&self) -> u64 {
        self.cancels_rebuilt.get()
    }
}

/// The first refusal an image the seeds of `call` name at `now_ms` draws: an
/// image no seed reads is not asked. A copy with one cannot serve the
/// transactions its record names.
pub(in crate::router) fn unreadable_seed_image(call: &Call, now_ms: i64) -> Option<String> {
    let reads = ImageReads::default();
    seeds_reading(call, now_ms, &reads);
    given_up_seeds(call, now_ms, &reads);
    answered_reading(call, now_ms, &reads);
    rejected_dialled_reading(call, now_ms, &reads);
    reads.refusal.take()
}
