//! The command funnel's messages: what a [`TransactionLayer`](super::TransactionLayer)
//! method asks of the owner task, each with the channel its reply rides
//! (`layer::commands` runs them).

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use sip_message::{SipMessage, SipRequest, SipResponse};
use sip_net::stream::TrustZone;
use sip_net::PeerAt;
use tokio::sync::oneshot;

use crate::event::ClientTransactionHandle;
use crate::seed::{HomedSeed, Reoffer};
use call::TxnKind;

use super::super::handled::Mark;
use super::super::held_cancel::CancelledInvite;
use super::super::home::HomeId;
use super::super::key::ServerTxnKey;
use super::super::next_hop::NextHop;
use super::super::orphan::OrphanOrigin;

/// Every send names the home it leaves from where no transaction decides it.
pub(in crate::layer) enum Command {
    SendRequest {
        msg: Box<SipRequest>,
        dest: NextHop,
        home: HomeId,
        txn_type: TxnKind,
        reply: oneshot::Sender<ClientTransactionHandle>,
    },
    /// Send a response through its server transaction; replies with the
    /// datagram that left. `awaits_ack`: a non-2xx INVITE final whose ACK is
    /// handed up.
    SendResponse {
        msg: Box<SipResponse>,
        dest: SocketAddr,
        home: HomeId,
        awaits_ack: bool,
        reply: oneshot::Sender<Bytes>,
    },
    /// Send a final as a stateless UAS, its request's server transaction
    /// forsaken; replies with the datagram that left.
    SendStatelessResponse {
        msg: Box<SipResponse>,
        dest: SocketAddr,
        home: HomeId,
        reply: oneshot::Sender<Bytes>,
    },
    SendRaw {
        call_id: String,
        buf: Vec<u8>,
        dest: NextHop,
        home: HomeId,
        reply: oneshot::Sender<()>,
    },
    /// Rebuild the in-flight INVITE transactions a materialised call names
    /// (ADR-0014), the server transaction `over` relinquished first while it
    /// is unanswered; replies with how many went in.
    Seed {
        call_ref: String,
        seeds: Vec<HomedSeed>,
        over: Option<ServerTxnKey>,
        reply: oneshot::Sender<usize>,
    },
    /// Process a datagram the consumer already holds against the map as it now
    /// stands, after seeding.
    Reoffer {
        message: Box<SipMessage>,
        src: SocketAddr,
        home: HomeId,
        whose: (Option<PeerAt>, Option<TrustZone>),
        reply: oneshot::Sender<Reoffer>,
    },
    /// Take back a 2xx this layer handed up, its call released since. The reply
    /// says whether it answers an INVITE client transaction no call holds.
    TakeBack2xx {
        resp: Box<SipResponse>,
        reply: oneshot::Sender<bool>,
    },
    CancelTxnsForCall {
        call_ref: String,
        origins: Vec<OrphanOrigin>,
        reply: oneshot::Sender<()>,
    },
    /// Delete every transaction of `call_ref` with nothing sent; replies with
    /// how many.
    RelinquishCall {
        call_ref: String,
        reply: oneshot::Sender<usize>,
    },
    /// Delete the Accepted client transactions of `call_ref`; replies how many.
    RelinquishAccepted {
        call_ref: String,
        reply: oneshot::Sender<usize>,
    },
    /// Delete the server transaction `key` with nothing sent; replies whether
    /// it was there.
    RelinquishServer {
        key: ServerTxnKey,
        reply: oneshot::Sender<bool>,
    },
    /// Delete the server transaction `key` with nothing sent while it has
    /// sent no final and holds no CANCEL's answers; replies whether it went.
    RelinquishUnansweredServer {
        key: ServerTxnKey,
        reply: oneshot::Sender<bool>,
    },
    /// Reply, every packet taken before being read, with how many events entered each
    /// output so far; `None` while some wait for room in one.
    EventsEntered {
        reply: oneshot::Sender<Option<Mark>>,
    },
    /// Attribute the server transaction `key`, opened attributed to no call,
    /// to `call_ref`. Nothing replies: the commands sent after it are taken
    /// after it.
    AttachServerToCall {
        key: ServerTxnKey,
        call_ref: String,
    },
    /// Count the transactions (any role/state) still attributed to `call_ref`,
    /// plus the in-dialog server transactions of a Call-ID in `call_ids`
    /// opened attributed to no call that have sent no final: the consumer
    /// attributes one only once it takes its request, so a count taken before
    /// then counts it already. Only the Call-IDs named are read.
    /// The B2BUA's acting-backup **self-release** (ADR-0014) polls this after
    /// serving a takeover event: when it reaches **0** the backup's served
    /// transaction(s) have met their obligation to the call (final response +
    /// ACK for an INVITE, Timer J/H for a non-INVITE, or on failure Timer F,
    /// or an INVITE's give-up plus its 64·T1 hold),
    /// so the acting-backup may shed its live takeover copy. Attribution — not
    /// `is_active()` — is deliberate: an INVITE server txn lingers in
    /// `Completed` or `Accepted` until its ACK, and shedding before the ACK
    /// would strand the ACK relay. A txn that lives on past its obligation (an
    /// INVITE server txn whose ACK it saw, in Confirmed for Timer I or
    /// Accepted for Timer L; an INVITE client txn Accepted for Timer M once
    /// its 2xx is handed up; a non-INVITE client txn Completed for Timer K once
    /// its final is) is no longer counted.
    ActiveTxnCount {
        call_ref: String,
        call_ids: Vec<String>,
        reply: oneshot::Sender<usize>,
    },
    /// Delete the client transaction on `branch` with nothing sent; replies
    /// whether it was there.
    RelinquishClient {
        branch: String,
        reply: oneshot::Sender<bool>,
    },
    /// See [`TransactionLayer::unanswered`](super::TransactionLayer::unanswered).
    Unanswered {
        reply: oneshot::Sender<usize>,
    },
    /// Whether a client transaction on `branch` is resident.
    HoldsClient {
        branch: String,
        reply: oneshot::Sender<bool>,
    },
    /// Forget every non-INVITE server transaction of `call_ref` that has sent
    /// no final; replies with how many.
    ForgetUnansweredOfCall {
        call_ref: String,
        reply: oneshot::Sender<usize>,
    },
    /// Answer every in-dialog INVITE server transaction of `call_ref` that
    /// has sent no final with `status` `reason`; replies with how many.
    AnswerUnansweredInvitesOfCall {
        call_ref: String,
        status: u16,
        reason: String,
        reply: oneshot::Sender<usize>,
    },
    /// Send the held answers to a CANCEL of the INVITE named by its Call-ID,
    /// From-tag and CSeq number, of the home and the authenticated peer `whence`
    /// states; replies whether they left.
    ReleaseCancel {
        call_id: String,
        from_tag: String,
        cseq: u32,
        invite: CancelledInvite,
        whence: (HomeId, Option<Arc<str>>),
        reply: oneshot::Sender<bool>,
    },
    /// Send the held ACK of the client INVITE transaction at `branch`;
    /// replies whether it left.
    ReleaseAck {
        branch: String,
        reply: oneshot::Sender<bool>,
    },
    /// Send the 100 Trying of the server INVITE transaction `key` names if it
    /// has sent nothing yet; replies whether the 100 left.
    ReleaseTrying {
        key: ServerTxnKey,
        reply: oneshot::Sender<bool>,
    },
    /// Arm the §17.2.1 bound of the server INVITE transaction `key` names
    /// from the instant the owner takes this. Nothing replies: the commands
    /// sent after it are taken after it.
    ArmTrying {
        key: ServerTxnKey,
    },
    /// Register `call_ref` for a one-shot
    /// [`TransactionEvent::CallQuiesced`](crate::TransactionEvent::CallQuiesced)
    /// when its last serving transaction clears (ADR-0014 self-release): one
    /// on its books, or one of a Call-ID in `call_ids` that
    /// [`ActiveTxnCount`](Self::ActiveTxnCount) counts. If none serves it
    /// already, `CallQuiesced` is emitted at once.
    WatchSelfRelease {
        call_ref: String,
        call_ids: Vec<String>,
        reply: oneshot::Sender<()>,
    },
}
