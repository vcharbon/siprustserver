//! The way to the transaction layer of a build whose worker may be given a
//! relay ([`super`]).

use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;

use b2bua_core::anchor::{facing, session_name};
use call::{Call, TxnKind};
use sip_message::sdp_sealed::KeyMayNotLeave;
use sip_message::{read_stored, Bytes, SipMessage, SipRequest, SipResponse};
use sip_txn::{
    ClientTransactionHandle, HomeId, HomeSendError, HomedSeed, NextHop, ServerTxnKey,
    TransactionLayer, TransactionLayerClosed, TxnSeed,
};

use crate::anchor::keys::{Facing, Keys};
use crate::dispatch::HandlerFailure;
use crate::router::wire::stand_in::stand_in;
use crate::router::RouterCtx;

/// The transaction layer as the router holds it: every method of the layer
/// that sends or seeds is one of this type's, which stops a message that
/// states a key, and every other is the layer's own. A stopped final leaves
/// its [`stand_in`] in its place; any other stopped send answers as a closed
/// layer does.
#[derive(Clone)]
pub struct Wire {
    txn: TransactionLayer,
    keys: Option<Arc<Keys>>,
}

impl Deref for Wire {
    type Target = TransactionLayer;

    fn deref(&self) -> &TransactionLayer {
        &self.txn
    }
}

impl Wire {
    /// The way to `txn` of a worker that seals the keys of its messages in
    /// `keys`, where it does.
    pub(crate) fn new(txn: TransactionLayer, keys: Option<Arc<Keys>>) -> Self {
        Self { txn, keys }
    }

    /// `image` as it leaves on no leg of a call, where it may state no key:
    /// `Some(None)` as it is, `None` where nothing leaves.
    fn opened(&self, image: &[u8]) -> Option<Option<Vec<u8>>> {
        let Some(keys) = &self.keys else { return Some(None) };
        if matches!(keys.opened(image, None), Ok(None)) {
            return Some(None);
        }
        keys.stop(None);
        Some(Some(stand_in(image)?.image().to_vec()))
    }

    fn opened_request(&self, msg: SipRequest) -> Option<SipRequest> {
        opened_as(msg, SipRequest::image, request, &mut |image| self.opened(image))
    }

    fn opened_response(&self, msg: SipResponse) -> Option<SipResponse> {
        opened_as(msg, SipResponse::image, response, &mut |image| self.opened(image))
    }

    /// [`TransactionLayer::send_request`].
    pub async fn send_request(
        &self,
        msg: SipRequest,
        dest: SocketAddr,
        txn_type: TxnKind,
    ) -> Result<ClientTransactionHandle, TransactionLayerClosed> {
        let msg = self.opened_request(msg).ok_or(TransactionLayerClosed)?;
        self.txn.send_request(msg, dest, txn_type).await
    }

    /// [`TransactionLayer::send_request_on`].
    pub async fn send_request_on(
        &self,
        msg: SipRequest,
        dest: impl Into<NextHop>,
        txn_type: TxnKind,
        home: HomeId,
    ) -> Result<ClientTransactionHandle, HomeSendError> {
        let msg = self.opened_request(msg).ok_or(HomeSendError::Closed)?;
        self.txn.send_request_on(msg, dest, txn_type, home).await
    }

    /// [`TransactionLayer::send_response`].
    pub async fn send_response(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
    ) -> Result<Bytes, TransactionLayerClosed> {
        let msg = self.opened_response(msg).ok_or(TransactionLayerClosed)?;
        self.txn.send_response(msg, dest).await
    }

    /// [`TransactionLayer::send_response_on`].
    pub async fn send_response_on(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
        home: HomeId,
    ) -> Result<Bytes, HomeSendError> {
        let msg = self.opened_response(msg).ok_or(HomeSendError::Closed)?;
        self.txn.send_response_on(msg, dest, home).await
    }

    /// [`TransactionLayer::send_refusal_awaiting_ack`].
    pub async fn send_refusal_awaiting_ack(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
    ) -> Result<Bytes, TransactionLayerClosed> {
        let msg = self.opened_response(msg).ok_or(TransactionLayerClosed)?;
        self.txn.send_refusal_awaiting_ack(msg, dest).await
    }

    /// [`TransactionLayer::send_refusal_awaiting_ack_on`].
    pub async fn send_refusal_awaiting_ack_on(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
        home: HomeId,
    ) -> Result<Bytes, HomeSendError> {
        let msg = self.opened_response(msg).ok_or(HomeSendError::Closed)?;
        self.txn.send_refusal_awaiting_ack_on(msg, dest, home).await
    }

    /// [`TransactionLayer::send_stateless_response`].
    pub async fn send_stateless_response(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
    ) -> Result<Bytes, TransactionLayerClosed> {
        let msg = self.opened_response(msg).ok_or(TransactionLayerClosed)?;
        self.txn.send_stateless_response(msg, dest).await
    }

    /// [`TransactionLayer::send_stateless_response_on`].
    pub async fn send_stateless_response_on(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
        home: HomeId,
    ) -> Result<Bytes, HomeSendError> {
        let msg = self.opened_response(msg).ok_or(HomeSendError::Closed)?;
        self.txn.send_stateless_response_on(msg, dest, home).await
    }

    /// [`TransactionLayer::send_raw`].
    pub async fn send_raw(
        &self,
        call_id: &str,
        buf: Vec<u8>,
        dest: SocketAddr,
    ) -> Result<(), TransactionLayerClosed> {
        let buf = self.opened(&buf).ok_or(TransactionLayerClosed)?.unwrap_or(buf);
        self.txn.send_raw(call_id, buf, dest).await
    }

    /// [`TransactionLayer::send_raw_on`].
    pub async fn send_raw_on(
        &self,
        call_id: &str,
        buf: Vec<u8>,
        dest: impl Into<NextHop>,
        home: HomeId,
    ) -> Result<(), HomeSendError> {
        let buf = self.opened(&buf).ok_or(HomeSendError::Closed)?.unwrap_or(buf);
        self.txn.send_raw_on(call_id, buf, dest, home).await
    }

    /// [`TransactionLayer::seed`].
    pub async fn seed(
        &self,
        call_ref: &str,
        seeds: Vec<impl Into<HomedSeed>>,
    ) -> Result<usize, TransactionLayerClosed> {
        self.seed_over(call_ref, seeds, None).await
    }

    /// [`TransactionLayer::seed_over`].
    pub async fn seed_over(
        &self,
        call_ref: &str,
        seeds: Vec<impl Into<HomedSeed>>,
        over: Option<ServerTxnKey>,
    ) -> Result<usize, TransactionLayerClosed> {
        let mut seeds: Vec<HomedSeed> = seeds.into_iter().map(Into::into).collect();
        for seed in &mut seeds {
            open_seed(&mut seed.txn, &mut |image| self.opened(image))
                .ok_or(TransactionLayerClosed)?;
        }
        self.txn.seed_over(call_ref, seeds, over).await
    }
}

/// The way to `txn` of a worker that seals no key.
#[cfg(test)]
pub(in crate::router) fn sealing_none(txn: TransactionLayer) -> Wire {
    Wire::new(txn, None)
}

/// The way out of the messages that leave on one leg of a call.
pub(in crate::router) struct Toward<'a> {
    ctx: &'a RouterCtx,
    call: &'a Call,
    facing: Option<Facing<'a>>,
}

/// The way out on the leg `leg_id` of `call`; a message on none, or on one
/// the call does not hold, may state no key.
pub(in crate::router) fn toward<'a>(
    ctx: &'a RouterCtx,
    call: &'a Call,
    leg_id: Option<&str>,
) -> Toward<'a> {
    let leg = leg_id.and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    let facing =
        leg.map(|leg| Facing { session: session_name(call), side: facing(call, &leg.leg_id) });
    Toward { ctx, call, facing }
}

/// Whether `image` leaves `out`: it states no key that may not leave there.
pub(in crate::router) fn may_leave(out: &Toward<'_>, image: &[u8]) -> bool {
    out.ctx.txn.keys.as_ref().is_none_or(|keys| keys.opened(image, out.facing).is_ok())
}

impl Toward<'_> {
    /// `image` as it leaves, `Some(None)` as it is. Where it states a key that
    /// may not leave on this leg the call ends, and its [`stand_in`] leaves,
    /// if it has one.
    fn opened(&self, image: &[u8]) -> Option<Option<Vec<u8>>> {
        let Some(keys) = &self.ctx.txn.keys else { return Some(None) };
        match keys.opened(image, self.facing) {
            Ok(opened) => Some(opened),
            Err(KeyMayNotLeave) => {
                keys.stop(Some(&self.call.call_ref));
                self.ctx.reaper.report(&self.call.call_ref, HandlerFailure::KeyMayNotLeave);
                Some(Some(stand_in(image)?.image().to_vec()))
            }
        }
    }

    fn opened_response(&self, msg: SipResponse) -> Option<SipResponse> {
        opened_as(msg, SipResponse::image, response, &mut |image| self.opened(image))
    }

    fn opened_request(&self, msg: SipRequest) -> Option<SipRequest> {
        opened_as(msg, SipRequest::image, request, &mut |image| self.opened(image))
    }

    pub(in crate::router) async fn send_request_on(
        &self,
        msg: SipRequest,
        dest: impl Into<NextHop>,
        txn_type: TxnKind,
        home: HomeId,
    ) -> Result<ClientTransactionHandle, HomeSendError> {
        let msg = self.opened_request(msg).ok_or(HomeSendError::Closed)?;
        self.ctx.txn.txn.send_request_on(msg, dest, txn_type, home).await
    }

    /// The image handed over, its keys sealed, where the layer sent it, or
    /// what stands for it, as it was given.
    pub(in crate::router) async fn send_response_on(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
        home: HomeId,
    ) -> Result<Bytes, HomeSendError> {
        let sealed = msg.image().clone();
        let msg = self.opened_response(msg).ok_or(HomeSendError::Closed)?;
        let opened = msg.image().clone();
        let sent = self.ctx.txn.txn.send_response_on(msg, dest, home).await?;
        Ok(if sent == opened { sealed } else { sent })
    }

    /// As [`send_response_on`](Self::send_response_on).
    pub(in crate::router) async fn send_refusal_awaiting_ack_on(
        &self,
        msg: SipResponse,
        dest: SocketAddr,
        home: HomeId,
    ) -> Result<Bytes, HomeSendError> {
        let sealed = msg.image().clone();
        let msg = self.opened_response(msg).ok_or(HomeSendError::Closed)?;
        let opened = msg.image().clone();
        let sent = self.ctx.txn.txn.send_refusal_awaiting_ack_on(msg, dest, home).await?;
        Ok(if sent == opened { sealed } else { sent })
    }

    pub(in crate::router) async fn send_raw_on(
        &self,
        call_id: &str,
        buf: Vec<u8>,
        dest: impl Into<NextHop>,
        home: HomeId,
    ) -> Result<(), HomeSendError> {
        let buf = self.opened(&buf).ok_or(HomeSendError::Closed)?.unwrap_or(buf);
        self.ctx.txn.txn.send_raw_on(call_id, buf, dest, home).await
    }
}

/// Hand the layer `seeds`, transactions of `call`, in the place of the
/// unanswered server transaction `over`, each message they send opened for
/// the leg it leaves on; how many went in, `None`, none of them in, from a
/// layer that is closed and where nothing may leave for one of them.
pub(in crate::router) async fn seed_over(
    ctx: &RouterCtx,
    call: &Call,
    mut seeds: Vec<HomedSeed>,
    over: Option<ServerTxnKey>,
) -> Option<usize> {
    if ctx.txn.keys.is_some() {
        for seed in &mut seeds {
            let leg = crate::router::placed_seeds::leg_of(call, &seed.txn);
            let out = toward(ctx, call, leg.map(|leg| leg.leg_id.as_str()));
            open_seed(&mut seed.txn, &mut |image| out.opened(image))?;
        }
    }
    ctx.txn.txn.seed_over(&call.call_ref, seeds, over).await.ok()
}

/// What opens an image: `Some(None)` where it leaves as it is, `None` where
/// nothing leaves in its place.
type Open<'a> = dyn FnMut(&[u8]) -> Option<Option<Vec<u8>>> + 'a;

/// Every message `seed` sends, opened by `open`; `None` where nothing may
/// leave for one. The requests a server transaction is keyed by are never sent, and
/// stay sealed.
fn open_seed(seed: &mut TxnSeed, open: &mut Open<'_>) -> Option<()> {
    let mut open_request = |held: &mut SipRequest| {
        *held = opened_as(held.clone(), SipRequest::image, request, open)?;
        Some(())
    };
    match seed {
        TxnSeed::ClientInvite { invite, cancel, ack_ahead, .. } => {
            open_request(invite)?;
            if let Some(cancel) = cancel {
                open_request(cancel)?;
            }
            if let Some((ack, _)) = ack_ahead {
                if let Some(opened) = open(ack)? {
                    *ack = opened;
                }
            }
        }
        TxnSeed::ClientGivenUp { invite, cancel, .. } => {
            open_request(invite)?;
            if let Some(cancel) = cancel {
                open_request(cancel)?;
            }
        }
        TxnSeed::ClientRejected { invite: request, .. }
        | TxnSeed::ClientNonInvite { request, .. } => open_request(request)?,
        TxnSeed::ServerInvite { provisional, .. } => {
            if let Some(held) = provisional {
                **held = opened_as((**held).clone(), SipResponse::image, response, open)?;
            }
        }
        TxnSeed::ServerAccepted { response: held, .. }
        | TxnSeed::ServerRejected { response: held, .. }
        | TxnSeed::ServerNonInviteAnswered { response: held, .. } => {
            *held = opened_as(held.clone(), SipResponse::image, response, open)?;
        }
        TxnSeed::ServerNonInvite { .. } => {}
    }
    Some(())
}

/// `msg` opened by `open`, read back as what it is by `typed`.
fn opened_as<M>(
    msg: M,
    image: fn(&M) -> &Bytes,
    typed: fn(SipMessage) -> Option<M>,
    open: &mut Open<'_>,
) -> Option<M> {
    match open(image(&msg))? {
        Some(opened) => typed(read_stored(&opened).ok()?),
        None => Some(msg),
    }
}

fn request(message: SipMessage) -> Option<SipRequest> {
    match message {
        SipMessage::Request(request) => Some(request),
        SipMessage::Response(_) => None,
    }
}

fn response(message: SipMessage) -> Option<SipResponse> {
    match message {
        SipMessage::Response(response) => Some(response),
        SipMessage::Request(_) => None,
    }
}

#[cfg(test)]
#[path = "sealed_tests.rs"]
mod tests;
