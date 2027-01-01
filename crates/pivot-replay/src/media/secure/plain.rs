//! The descriptions of a party whose media is RTP: under a plain profile, a
//! stream offered under a secured one refused (RFC 3264 §6).

use std::sync::{Mutex, MutexGuard, PoisonError};

use pivot_interpreter::{Carrier, Dir};
use sip_message::sdp_doc::parse_sdp_body;

use super::description::{covered, is_secured, plain, Cover};
use super::exchange::Exchange;

/// What a leg whose party's media is RTP exchanged so far.
#[derive(Default)]
pub(in crate::media) struct Plain(Mutex<Exchange>);

impl Plain {
    fn exchange(&self) -> MutexGuard<'_, Exchange> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(in crate::media) fn crosses(&self, dir: Dir, wire: &[u8]) {
        self.exchange().crosses(dir, wire);
    }

    /// `own`, which the party sends in a `carrier`, as its media travels.
    pub(in crate::media) fn described(&self, carrier: Carrier<'_>, own: &str) -> String {
        let exchange = self.exchange();
        let offer = exchange.answered_by(Dir::Out, carrier).and_then(parse_sdp_body);
        let offered = offer.map(|offer| offer.media).unwrap_or_default();
        covered(own, |index, transport| {
            let transport = plain(transport)?;
            let offered = offered.get(index).filter(|offered| is_secured(&offered.transport));
            Some(Cover {
                transport: offered.map_or(transport, |offered| &offered.transport).to_string(),
                cryptos: Vec::new(),
                refused: offered.is_some(),
            })
        })
    }
}
