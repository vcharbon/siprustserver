//! The ACKs a takeover sends once at the seed: each confirmed dialog's ACK of
//! the 2xx its last INVITE took, as the record holds it. The turn that sent it
//! may have been applied at the backup while its effects died with the node
//! that took it (ADR-0055 §3), so the answerer may still await it, repeating
//! its 2xx to the dead node until the proxy reads it dead (RFC 3261
//! §13.3.1.4). Sent before anything the copy sends on the dialog, so the peer
//! sees its 2xx acknowledged before a later request (§13.2.2.4, §14.1); a
//! repeat is the answerer's to discard.

use std::net::SocketAddr;

use call::{Call, DialogState};

/// One ACK owed at a takeover: its leg's Call-ID, the datagram as it left,
/// and where it went.
pub(super) struct OwedAck {
    pub(super) call_id: String,
    pub(super) datagram: Vec<u8>,
    pub(super) dest: SocketAddr,
}

/// The ACK of every dialog of `call` that is confirmed, no BYE ending it,
/// whose last INVITE took a 2xx this side ACKed: the record keeps that ACK
/// ([`call::InviteExchange::emitted_ack`]). A dialog a BYE ends or ended may
/// have seen that BYE leave, and an ACK after it acknowledges nothing.
pub(super) fn owed_acks(call: &Call) -> Vec<OwedAck> {
    std::iter::once(&call.a_leg)
        .chain(call.b_legs.iter())
        .flat_map(|leg| {
            leg.dialogs
                .iter()
                .filter(|d| d.state == DialogState::Confirmed)
                .filter_map(call::helpers::sent_exchange)
                .filter(|x| x.ack_branch.is_some())
                .filter_map(|x| x.emitted_ack.as_ref())
                .filter_map(|ack| {
                    let (datagram, (host, port)) = ack.wire();
                    Some(OwedAck {
                        call_id: leg.call_id.clone(),
                        datagram: datagram.to_vec(),
                        dest: sip_net::ip_socket_addr(host, port)?,
                    })
                })
        })
        .collect()
}

#[cfg(test)]
mod tests;
