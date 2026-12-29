//! The caller's identity as each leg the B2BUA originates for her call
//! carries it, sip or tel (RFC 3966). The lane's routing restates the
//! Request-URI alone, keeping the user she dialled (RFC 3261 §19.1.6), so the
//! callee's INVITE names her Request-URI's user, and carries her From and To
//! URIs and her P-Asserted-Identity and P-Preferred-Identity rows as she wrote
//! them (RFC 3261 §16.6, RFC 3325 §9.1, §9.2). A transferee's INVITE names
//! the user of the Refer-To that asked for it (RFC 3515 §2.4.1).

use std::net::SocketAddr;

use layer_harness::Stamped;
use scenario_harness::legpick::LegInfo;
use sip_message::header::Uri;
use sip_message::{sniff, SipStr};
use sip_net_testkit::SignalingNetworkEvent;

/// The rows compared byte for byte between the caller's INVITE and each
/// callee leg's.
const RELAYED_ROWS: &[&str] = &["P-Asserted-Identity", "P-Preferred-Identity"];

/// A field a leg did not carry as the caller stated it.
#[derive(Debug)]
pub(super) struct Mismatch {
    pub(super) field: &'static str,
    pub(super) stated: String,
    pub(super) carried: String,
}

/// Whether every leg the B2BUA at `b2bua` originated toward `callees` and
/// `transferee` carries the caller's identity as the lane's routing states it;
/// `Err` names the first field a leg does not carry so.
pub(super) fn kept(
    events: &[Stamped<SignalingNetworkEvent>],
    b2bua: SocketAddr,
    callees: &[SocketAddr],
    transferee: Option<SocketAddr>,
) -> Result<(), Mismatch> {
    let invites = initial_invites(events);
    let Some(caller) = invites.iter().find(|(to, _)| *to == b2bua).map(|(_, m)| *m) else {
        return Ok(());
    };
    for (_, leg) in invites.iter().filter(|(to, _)| callees.contains(to)) {
        same(user_of(sniff::request_uri(caller)), user_of(sniff::request_uri(leg)), "R-URI user")?;
        for name in ["From", "To"] {
            same(sniff::name_addr_uri(caller, name), sniff::name_addr_uri(leg, name), name)?;
        }
        for name in RELAYED_ROWS {
            same(sniff::header_values(caller, name), sniff::header_values(leg, name), name)?;
        }
    }
    let refer_to = refer_to(events, b2bua);
    for (_, leg) in invites.iter().filter(|(to, _)| Some(*to) == transferee) {
        if let Some(refer_to) = &refer_to {
            same(user_of(Some(refer_to.clone())), user_of(sniff::request_uri(leg)), "Refer-To")?;
        }
    }
    Ok(())
}

/// `sent` equal to `relayed`, else the mismatch of `field`.
fn same<T: PartialEq + std::fmt::Debug>(
    sent: T,
    relayed: T,
    field: &'static str,
) -> Result<(), Mismatch> {
    match sent == relayed {
        true => Ok(()),
        false => {
            Err(Mismatch { field, stated: format!("{sent:?}"), carried: format!("{relayed:?}") })
        }
    }
}

/// The first copy of each dialog-creating INVITE sent, with its destination.
fn initial_invites(events: &[Stamped<SignalingNetworkEvent>]) -> Vec<(SocketAddr, &[u8])> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for e in events {
        let SignalingNetworkEvent::SendCalled { to, msg, .. } = &e.event else { continue };
        if !LegInfo::new(msg).is_initial_invite() {
            continue;
        }
        let call_id = sniff::call_id(msg);
        if !seen.contains(&call_id) {
            seen.push(call_id);
            out.push((*to, msg.as_slice()));
        }
    }
    out
}

/// The URI of the first Refer-To a party sent the B2BUA at `b2bua`.
fn refer_to(events: &[Stamped<SignalingNetworkEvent>], b2bua: SocketAddr) -> Option<String> {
    events.iter().find_map(|e| match &e.event {
        SignalingNetworkEvent::SendCalled { to, msg, .. } if *to == b2bua => {
            sniff::name_addr_uri(msg, "Refer-To")
        }
        _ => None,
    })
}

/// The user a URI text names, its tel subscriber included
/// ([`Uri::user_identity`]).
fn user_of(uri: Option<String>) -> Option<String> {
    Uri::parse(&SipStr::owned(&uri?)).ok()?.user_identity()
}
