//! The seeds a consumer hands the layer to rebuild in-flight transactions it
//! never saw the first copy of — a call materialised from a replica (ADR-0014,
//! ADR-0055 §2) — and the disposition of a datagram re-offered against them.

use std::net::SocketAddr;

use sip_message::{SipHeader, SipRequest, SipResponse};
use sip_net::stream::TrustZone;
use sip_net::PeerAt;

use crate::layer::via_marks::extract_via_custom_params;
use crate::HomeId;

/// A transaction to rebuild, where it lives and whom it is with, as the record of its
/// leg states them.
#[derive(Debug, Clone)]
pub struct HomedSeed {
    pub txn: TxnSeed,
    /// The home it sends from, and takes messages on alone.
    pub home: HomeId,
    /// The authenticated peer it is with, and nobody else; `None` where peers are not
    /// authenticated. On a home whose peers are, a transaction that names none is
    /// nobody's.
    pub peer: Option<PeerAt>,
    /// The trust zone it is with, and no other, where the host tells zones apart.
    pub zone: Option<TrustZone>,
    /// On a client INVITE that dialled its leg: the BYE its late 2xx may draw.
    pub bye: SeededBye,
}

/// What the BYE of a dialog that a 2xx to a seeded INVITE opens states, once the
/// INVITE's call is released (RFC 3261 §15.1.1): what the node that sent the INVITE
/// would have stated. Empty, the BYE is numbered from the INVITE and states no line
/// past the dialog's own.
#[derive(Debug, Clone, Default)]
pub struct SeededBye {
    /// By To-tag, the highest CSeq this side spent on each early dialog it sent a
    /// request on (§12.2.1.1).
    pub spent: Vec<(String, u32)>,
    /// The header lines, `Reason` (RFC 3326 §2) among them.
    pub lines: Box<[SipHeader]>,
}

impl From<TxnSeed> for HomedSeed {
    /// On the first home, with no authenticated peer, its BYE stated nothing.
    fn from(txn: TxnSeed) -> Self {
        Self { txn, home: HomeId::FIRST, peer: None, zone: None, bye: SeededBye::default() }
    }
}

/// One transaction to rebuild, typed on the record's terms
/// ([`TransactionLayer::seed`](crate::TransactionLayer::seed)). The first copy
/// of its request, and of its final, already left the wire from the node that
/// held it. A client INVITE the record holds no provisional for is re-sent at the
/// seed, unless it gave up; no other INVITE seed is.
#[derive(Debug, Clone)]
pub enum TxnSeed {
    /// A client INVITE this side sent toward `dest`, still awaiting its final:
    /// keyed by the INVITE's top-Via branch and attributed from its Via `cr` /
    /// `lg` params. `bound_ms` is what is left
    /// of the Timer B the first copy started, for an INVITE nothing answered
    /// (RFC 3261 §17.1.1.2): the seed then ends unreported, its hop reported
    /// dead already (ADR-0044).
    /// `invite_left_ms` is what is left, where `bound_ms` is none, of the INVITE
    /// bound the first copy started, 0 once it ended, its end reported; `None`
    /// where the record names no end, the whole bound then runs from the seed.
    /// The first-response deadline and Timer B run from that first copy too. Each
    /// of the three, ended or not, leaves a callee that answered 2xx the time to
    /// repeat it (§13.3.1.4).
    /// `provisional` says the record holds a provisional for it: the seed opens
    /// `Proceeding`, else `Trying`, where a CANCEL waits for one (RFC 3261
    /// §9.1), and the INVITE is re-sent at the seed so the callee resends
    /// its latest provisional (§17.2.1).
    /// `cancel` is a CANCEL the record says this side sent for it: held until
    /// its first provisional (§9.1), so sent at the seed, with no INVITE, on
    /// one that opens `Proceeding`.
    /// `ack_ahead` is the ACK, as it left and where, of the 2xx to the INVITE
    /// the dialog sent before this one: sent once at the seed, ahead of the
    /// re-sent INVITE, so the peer never sees it while that INVITE is still
    /// unacknowledged (§14.1, RFC 6026 §7.1); a repeat is absorbed (§13.2.2.4).
    ClientInvite {
        invite: SipRequest,
        dest: SocketAddr,
        provisional: bool,
        cancel: Option<Box<SipRequest>>,
        ack_ahead: Option<(Vec<u8>, SocketAddr)>,
        bound_ms: Option<u64>,
        invite_left_ms: Option<u64>,
    },
    /// A client INVITE this side sent toward `dest`, 64·T1 ago or more, and sends
    /// no more: Timer B ended it (RFC 3261 §17.1.1.2), or may have. Keyed and attributed as
    /// `ClientInvite` is, held for `bound_ms` from the seed, what is left of
    /// the give-up's hold. Nothing is sent for it and its end is not reported.
    /// A late provisional releases `cancel` (§9.1); a late non-2xx is ACKed.
    /// `takes_2xx` says a late 2xx to a re-INVITE is handed up, for the consumer
    /// to ACK (§13.2.2.4): the record does not rule out that its target rang,
    /// and one who rang is under no Timer B. Else it is owed nothing (RFC 6026
    /// §7.2). One to a dialling INVITE is always handed up.
    ClientGivenUp {
        invite: SipRequest,
        dest: SocketAddr,
        cancel: Option<Box<SipRequest>>,
        bound_ms: u64,
        takes_2xx: bool,
    },
    /// A client INVITE this side sent toward `dest` that took a non-2xx
    /// final, its ACK not known to have left: `invite` as it left, keyed by
    /// its top-Via branch and attributed from its Via `cr` / `lg` params. It
    /// runs in Completed for `bound_ms` from the seed, what is left of the
    /// Timer D the final started, ACKing each copy of a non-2xx final on its
    /// branch and absorbing it (RFC 3261 §17.1.1.2): the record may be ahead
    /// of the wire, so the first ACK may never have left, and the callee
    /// repeats its final until one arrives (§17.2.1).
    ClientRejected { invite: SipRequest, dest: SocketAddr, bound_ms: u64 },
    /// A server INVITE this side admitted and has not answered: `request`,
    /// rebuilt from the record as far as a response to it reads it — Via
    /// stack, From, To, Call-ID, CSeq. Keyed by its top-Via branch and sent-by
    /// (RFC 3261 §17.2.3). `to_tag` is the To-tag the node that held it
    /// already put on a provisional, so every response this layer sends on the
    /// transaction carries the tag the peer's early dialog holds (RFC 3261
    /// §17.2.1); `None` when none went out yet. `provisional` is the latest
    /// provisional the record holds as sent on it, as it left: sent once at
    /// the seed toward the top Via's response target — the record may be
    /// ahead of the wire, and a repeat is harmless (§13.3.1.1) — and the
    /// response a copy of the INVITE draws. It runs as an INVITE this layer
    /// admitted itself: a retransmission draws its latest provisional, a
    /// CANCEL 200 + 487 and `Cancelled`, a release its final.
    ServerInvite {
        request: SipRequest,
        to_tag: Option<String>,
        provisional: Option<Box<SipResponse>>,
        leg_id: Option<String>,
    },
    /// A server INVITE this side answered 2xx and still awaits the ACK for:
    /// `response`, the 2xx as it left, keyed by its top-Via branch and sent-by
    /// (RFC 3261 §17.2.3). It runs in RFC 6026 Accepted for Timer L from the
    /// seed, passing every ACK up, and answers each copy of the INVITE with
    /// `response` — this stack's choice over §8.7's silent absorption: the
    /// node holding the seed never sent the 2xx the copy may have missed. It
    /// holds a takeover copy for Timer L unless an ACK on its own branch
    /// detaches it: a 2xx's ACK takes a new branch. A transaction already on its key that has sent no final
    /// takes `response` as its final: the one the INVITE's retransmission
    /// opened before the record was read sends it once, a seeded one leaves
    /// it to the 2xx's retransmission ladder (RFC 3261 §13.3.1.4).
    ServerAccepted { response: SipResponse, leg_id: Option<String> },
    /// A server INVITE this side answered with a non-2xx final, its ACK not
    /// known to have arrived: `response`, the final as it left, keyed by its
    /// top-Via branch and sent-by (RFC 3261 §17.2.3). It runs in Completed
    /// from the seed and sends `response` toward its top Via's response target
    /// (RFC 3261 §18.2.2; `dest` where that names no IP) on Timer G until the
    /// ACK, or Timer H (§17.2.1): the record may be ahead of
    /// the wire, so the first copy may never have left, and one that did drew
    /// its ACK toward the node that sent it. A copy of the INVITE draws
    /// `response` again. A transaction already on its key that has sent no
    /// final takes `response` as its final and sends it. `bound_ms` is what
    /// is left of the Timer H the final started when the seeding node knows
    /// it; `None` holds a whole Timer H from the seed. `awaits_ack`: the
    /// consumer awaits the ACK of a re-INVITE's refusal before it sends an
    /// INVITE of its own on the dialog (§14.1), so that ACK is handed up;
    /// otherwise it is absorbed.
    ServerRejected {
        response: SipResponse,
        dest: SocketAddr,
        leg_id: Option<String>,
        bound_ms: Option<u64>,
        awaits_ack: bool,
    },
    /// A client non-INVITE this side sent toward `dest`, still awaiting its
    /// final: `request` as it left, keyed by its top-Via branch and attributed
    /// from its Via `cr` / `lg` params. It sends `request`'s image, byte for
    /// byte, under that branch once at the seed — the record may be ahead of
    /// the wire, so the first copy may never have left — then on Timer E from
    /// the seed, and gives up `bound_ms` from the seed: what is left of the
    /// Timer F the first copy started (RFC 3261 §17.1.2.2). A UAS that
    /// answered the first copy repeats its final to the retransmission
    /// (§17.2.2).
    ClientNonInvite { request: SipRequest, dest: SocketAddr, bound_ms: u64 },
    /// A server non-INVITE this side received and has not answered:
    /// `request`, rebuilt from the record as far as a response to it reads it
    /// — Via stack, From, To, Call-ID, CSeq — keyed by its top-Via branch,
    /// sent-by and method (RFC 3261 §17.2.3). A retransmission is absorbed
    /// with nothing sent; the consumer's final leaves on it.
    ServerNonInvite { request: SipRequest, leg_id: Option<String> },
    /// A server non-INVITE this side answered with a final: `response`, the
    /// final as it left, keyed by its top-Via branch, sent-by and method
    /// (RFC 3261 §17.2.3). It runs in Completed from the seed for `bound_ms`,
    /// what is left of the Timer J its final started, and sends `response`
    /// once at the seed toward the transaction's response
    /// target (§18.2.2; `dest` where that names no IP) — the record may be
    /// ahead of the wire, so the first copy may never have left — and again to
    /// each copy of the request (§17.2.2), so a copy that reaches this node
    /// after the final was decided elsewhere is never handed up as a new
    /// request. A transaction already on its key that has sent no final takes
    /// `response` as its final and sends it to the copy that opened it.
    ServerNonInviteAnswered {
        response: SipResponse,
        dest: SocketAddr,
        bound_ms: u64,
        leg_id: Option<String>,
    },
}

impl TxnSeed {
    /// The request or the response it is rebuilt from, and whether this side sent that
    /// request.
    fn stated(&self) -> (Stated<'_>, bool) {
        match self {
            Self::ClientInvite { invite, .. }
            | Self::ClientGivenUp { invite, .. }
            | Self::ClientRejected { invite, .. } => (Stated::Request(invite), true),
            Self::ClientNonInvite { request, .. } => (Stated::Request(request), true),
            Self::ServerInvite { request, .. } | Self::ServerNonInvite { request, .. } => {
                (Stated::Request(request), false)
            }
            Self::ServerAccepted { response, .. }
            | Self::ServerRejected { response, .. }
            | Self::ServerNonInviteAnswered { response, .. } => (Stated::Response(response), false),
        }
    }

    /// The top-Via branch of the request a server transaction answers; `None` for a client
    /// one.
    pub fn server_branch(&self) -> Option<&str> {
        match self.stated() {
            (_, true) => None,
            (Stated::Request(req), false) => req.top_via().branch(),
            (Stated::Response(resp), false) => resp.top_via().branch(),
        }
    }

    /// The leg it names: a client transaction's in the `lg` of its Via.
    pub fn leg_id(&self) -> Option<String> {
        match self {
            Self::ServerInvite { leg_id, .. }
            | Self::ServerAccepted { leg_id, .. }
            | Self::ServerRejected { leg_id, .. }
            | Self::ServerNonInvite { leg_id, .. }
            | Self::ServerNonInviteAnswered { leg_id, .. } => leg_id.clone(),
            Self::ClientInvite { invite, .. }
            | Self::ClientGivenUp { invite, .. }
            | Self::ClientRejected { invite, .. } => extract_via_custom_params(invite).leg_id,
            Self::ClientNonInvite { request, .. } => extract_via_custom_params(request).leg_id,
        }
    }

    /// The Call-ID of its request and this side's tag in its dialog, where it has one.
    pub fn dialog(&self) -> (&str, Option<&str>) {
        let (stated, is_client) = self.stated();
        let (call_id, from, to) = match stated {
            Stated::Request(req) => (req.call_id(), req.from(), req.to()),
            Stated::Response(resp) => (resp.call_id(), resp.from(), resp.to()),
        };
        (call_id.as_str(), if is_client { from.tag() } else { to.tag() })
    }
}

/// What a seed is rebuilt from.
enum Stated<'a> {
    Request(&'a SipRequest),
    Response(&'a SipResponse),
}

/// What [`TransactionLayer::reoffer`](crate::TransactionLayer::reoffer) made
/// of a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reoffer {
    /// A transaction in the map took it: a response or a CANCEL ran the path
    /// its first arrival would have, a request was absorbed with nothing sent.
    Matched,
    /// No transaction took it; nothing was sent and nothing was emitted.
    Unmatched,
    /// Its Call-ID is muted (ADR-0063 §4): dropped as one from the wire is,
    /// nothing sent and nothing emitted. The consumer drops its copy.
    Muted,
}
