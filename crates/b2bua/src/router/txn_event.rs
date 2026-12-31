//! A transaction-layer event as the router takes it ([`work`]): a call
//! event, with what the layer states beside it ([`Arrival`]), or a Call-ID's
//! budget trip.

use std::sync::Arc;

use b2bua_sdk::event::{CallEvent, HOP_ALIVE_TOPIC};
use call::{AuthenticatedPeer, CertificateFacts};
use sip_message::{Method, SipMessage};
use sip_net::stream::{PeerIdentity, PeerName, TlsVersion};
use sip_txn::{SentFor, TransactionEvent};
use tokio::time::Instant;

use super::{RouterCtx, Work};
#[cfg(feature = "media")]
use crate::anchor::keys::{StatedKeys, Unsealable};

/// What the transaction layer states of an event, beside the event. An event
/// the node raised itself states nothing.
#[derive(Clone, Debug, Default)]
pub(crate) struct Arrival {
    /// A response it carries answered a client transaction the layer holds.
    pub(crate) matched_client_txn: bool,
    /// The call the request that response answers was sent for ([`SentFor`]).
    pub(crate) sent_for: Option<Box<SentFor>>,
    /// The receipt of a request it carries that opened a server transaction:
    /// the instant its datagram arrived
    /// ([`TransactionEvent::Message::opened_at`]).
    pub(crate) opened_at: Option<Instant>,
    /// The authenticated peer that left a request unanswered, for a timeout.
    pub(crate) silent: Option<PeerName>,
    /// The media keys the message states, sealed in it.
    #[cfg(feature = "media")]
    pub(crate) keys: Option<Arc<StatedKeys>>,
}

impl Arrival {
    pub(crate) fn sent_for(&self) -> Option<&SentFor> {
        self.sent_for.as_deref()
    }
}

/// What the record of a call `message` opens keeps of `peer`, who sent it: `None`
/// for a message that opens none, an INVITE outside a dialog being the one that does.
fn caller_of(message: &SipMessage, peer: Option<&PeerIdentity>) -> Option<Box<AuthenticatedPeer>> {
    let SipMessage::Request(req) = message else { return None };
    if *req.method() != Method::Invite || req.to().tag().is_some() {
        return None;
    }
    let peer = peer?;
    let certificate = peer.certificate.as_ref().map(|shown| {
        let authorities = shown.authorities.iter().map(|label| label.to_string()).collect();
        let (issuer, serial) = (&shown.issuer, &shown.serial);
        CertificateFacts::new(authorities, &shown.names, issuer, serial, &shown.fingerprint)
    });
    let tls = match peer.version {
        TlsVersion::V1_2 => "1.2",
        TlsVersion::V1_3 => "1.3",
    };
    Some(Box::new(AuthenticatedPeer {
        name: peer.name.to_string(),
        certificate,
        from: peer.ends.peer,
        reached: peer.ends.local,
        tls: tls.to_string(),
    }))
}

fn name_of(peer: Option<Arc<PeerIdentity>>) -> Option<Arc<str>> {
    peer.map(|peer| peer.name.shared())
}

/// `event`, the transaction layer's, as the router of `ctx` takes it
/// ([`work`]), now, the media keys its message states sealed on a worker
/// whose relay secures media.
pub(super) fn taken(ctx: &RouterCtx, event: TransactionEvent) -> Work {
    let now_ms = ctx.clock.now_ms();
    #[cfg(feature = "media")]
    if let Some(keys) = ctx.anchor.as_ref().and_then(|relay| relay.keys()) {
        let mut event = event;
        let TransactionEvent::Message { message, datagram, .. } = &mut event else {
            return work(event, now_ms);
        };
        return match keys.seal(message, datagram) {
            Err(Unsealable) => {
                tracing::error!("a message whose media keys cannot be sealed: dropped");
                Work::Unsealable
            }
            Ok(keys) => match work(event, now_ms) {
                Work::Event(event, arrival) => Work::Event(event, Arrival { keys, ..arrival }),
                other => other,
            },
        };
    }
    work(event, now_ms)
}

/// `event`, the transaction layer's, as the router's work: a Call-ID's budget
/// trip as itself, every other event as a [`CallEvent`] and its [`Arrival`].
/// A timeout names the incarnation its Via marked, and the notice that a
/// watched call's last transaction cleared is the self-release notice
/// ([`super::quiesced::notice`]); a hop reported alive is the
/// [`HOP_ALIVE_TOPIC`] internal event of its call. A CANCEL the layer answered is stamped
/// `now_ms`, the instant its event reached the run loop.
pub(super) fn work(event: TransactionEvent, now_ms: i64) -> Work {
    let event = match event {
        TransactionEvent::Message {
            message,
            src,
            home,
            matched_client_txn,
            sent_for,
            datagram,
            peer,
            zone,
            opened_at,
        } => {
            let arrival = Arrival { matched_client_txn, sent_for, opened_at, ..Default::default() };
            let home = home.index();
            let caller = caller_of(&message, peer.as_deref());
            let wrote_from = peer.as_ref().map_or(src, |peer| peer.ends.peer);
            let (peer, zone) = (name_of(peer), zone.map(|zone| zone.shared()));
            return Work::Event(
                CallEvent::Sip { message, src, datagram, home, peer, zone, wrote_from, caller },
                arrival,
            );
        }
        TransactionEvent::CallIdBudgetTripped(trip) => return Work::BudgetTripped(trip),
        TransactionEvent::Cancelled {
            call_id,
            from_tag,
            invite_cseq,
            in_dialog,
            headers,
            to_tag,
            home,
            peer,
            zone,
        } => CallEvent::Cancelled {
            call_id,
            from_tag,
            invite_cseq,
            in_dialog,
            headers,
            to_tag,
            at_ms: now_ms,
            home: home.index(),
            peer: name_of(peer),
            zone: zone.map(|zone| zone.shared()),
        },
        TransactionEvent::Timeout {
            branch,
            call_ref,
            leg_id,
            incarnation_mark,
            method,
            cseq,
            destination,
            peer,
            kind,
        } => {
            let incarnation = call_ref
                .as_deref()
                .zip(incarnation_mark.as_deref())
                .map(|(call_ref, mark)| call::derive_incarnation(call_ref, mark));
            let event = CallEvent::Timeout {
                branch,
                call_ref,
                leg_id,
                method,
                cseq,
                destination,
                timeout_kind: kind,
                incarnation,
            };
            return Work::Event(event, Arrival { silent: peer, ..Default::default() });
        }
        TransactionEvent::HopAlive { branch, call_ref, leg_id, incarnation_mark } => {
            let incarnation =
                incarnation_mark.map(|mark| call::derive_incarnation(&call_ref, &mark));
            CallEvent::InternalEvent {
                call_ref,
                topic: HOP_ALIVE_TOPIC.to_string(),
                outcome: String::new(),
                payload: serde_json::json!({ "leg_id": leg_id, "branch": branch }),
                body: Vec::new(),
                incarnation,
            }
        }
        TransactionEvent::CallQuiesced { call_ref } => super::quiesced::notice(call_ref),
    };
    Work::Event(event, Arrival::default())
}

/// `event` as the [`CallEvent`] and [`Arrival`] [`work`] makes of it; `None`
/// for a Call-ID's budget trip, which is no call's event.
#[cfg(test)]
pub(super) fn call_event(event: TransactionEvent, now_ms: i64) -> Option<(CallEvent, Arrival)> {
    match work(event, now_ms) {
        Work::Event(event, arrival) => Some((event, arrival)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use call::TxnTimeoutKind;

    use super::*;

    fn timeout(call_ref: Option<&str>, mark: Option<&str>) -> CallEvent {
        let (event, _) = call_event(
            TransactionEvent::Timeout {
                branch: "z9hG4bK-t".into(),
                call_ref: call_ref.map(str::to_string),
                leg_id: Some("b-1".into()),
                incarnation_mark: mark.map(str::to_string),
                method: Some("INVITE".into()),
                cseq: 1,
                destination: None,
                peer: None,
                kind: TxnTimeoutKind::Response,
            },
            0,
        )
        .expect("a call's event");
        event
    }

    #[test]
    fn a_timeout_names_the_incarnation_its_via_marked() {
        assert_eq!(timeout(Some("w0|cid|tag"), Some("k3")).incarnation(), Some("w0|cid|tag#k3"));
        assert_eq!(timeout(Some("w0|cid|tag"), None).incarnation(), None, "unmarked");
        assert_eq!(timeout(None, Some("k3")).incarnation(), None, "attributed to no call");
    }

    #[test]
    fn a_hop_reported_alive_is_its_calls_internal_event() {
        let (event, arrival) = call_event(
            TransactionEvent::HopAlive {
                branch: "z9hG4bK-a".into(),
                call_ref: "w0|cid|tag".into(),
                leg_id: "b-1".into(),
                incarnation_mark: Some("k3".into()),
            },
            0,
        )
        .expect("a call's event");
        assert!(!arrival.matched_client_txn);
        let CallEvent::InternalEvent { call_ref, topic, payload, .. } = &event else {
            panic!("an internal event: {event:?}");
        };
        assert_eq!(call_ref, "w0|cid|tag");
        assert_eq!(topic, HOP_ALIVE_TOPIC);
        assert_eq!(payload["leg_id"], "b-1");
        assert_eq!(payload["branch"], "z9hG4bK-a");
        assert_eq!(event.incarnation(), Some("w0|cid|tag#k3"));
    }
}

#[cfg(test)]
#[path = "txn_event_caller_tests.rs"]
mod caller_tests;
