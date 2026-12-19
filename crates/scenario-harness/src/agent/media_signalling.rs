//! What a run's SIP negotiated for its media, as the media rules read it:
//! one session per Call-ID, read by `media-signalling` from the run's
//! messages, every copy of one folded into one.

use media_signalling::Reading;
use rtp_rules::{Formats, Signalling};
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

use super::media_messages::messages;

/// The sessions `entries` negotiate, and the formats their `rtpmap`s bind;
/// `None` when no message carries a session description, so a run with no
/// signalling of its media runs no rule against it.
pub(crate) fn negotiated(entries: &[RecordedSipEntry]) -> Option<(Signalling, Formats)> {
    let mut reading: Reading<String> = Reading::new();
    for message in messages(entries) {
        let Some(call_id) = sniff::call_id(message.raw) else { continue };
        reading.feed(call_id, &message);
    }
    reading.finish()
}
