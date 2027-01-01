//! The inbound path: one dispatcher per defined endpoint parses the routing
//! key, applies the per-call loss/retransmit state, and delivers to the right
//! call's inbox — or counts-and-drops. Plus the pending-slot reaper.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rfc_rules::loss::Fate;
use scenario_harness::claim::{resolve_claim, ClaimRule};
use scenario_harness::legpick::LegInfo;
use sip_message::preparse::is_invite_request_buffer;
use sip_message::sniff;
use sip_net::queue::PacketQueue;
use sip_net::{Recipient, UdpEndpoint, UdpPacket};
use tokio::time::Instant;

use super::datagram::Datagram;
use super::endpoint::put;
use super::late_answer::{refuse_cancel, LateReply};
use super::late_final::Reply;
use super::registry::SocketRegistry;
use super::stats::{MuxStats, OrphanReason};
use super::{CallSlot, Delivery, Key, MuxSocket};

/// The orphan observer's label of a request on a released call's Call-ID its
/// hold-back answered, refused or absorbed.
pub const RELEASED_REQUEST: &str = "released-request";

/// The orphan observer's label of a final to the INVITE a released call last
/// sent, which its hold-back acknowledged, answered or absorbed.
pub const RELEASED_FINAL: &str = "released-final";

/// One socket's dispatcher: parse the routing key, deliver or count-and-drop. What it
/// answers itself leaves on the connection its request came on (RFC 3261 §18.2.2).
/// Exits when the endpoint's inbox closes (fabric endpoint dropped) or the
/// owning [`MuxSocket`] is gone.
pub(super) async fn dispatch_loop(mux: std::sync::Weak<MuxSocket>, endpoint: Arc<dyn UdpEndpoint>) {
    while let Some(pkt) = endpoint.as_ref().recv().await {
        let Some(mux) = mux.upgrade() else { return };
        for (datagram, dst) in route(&mux, &pkt) {
            // Best effort, as any UDP send: a lost ACK draws the final again.
            let came_on = pkt.connection.filter(|_| dst == pkt.src).map(Recipient::Connection);
            let _ = put(mux.endpoint.as_ref(), &datagram, dst, came_on.as_ref()).await;
        }
    }
}

/// Demux precedence: (1) known Call-ID — covers EVERY in-dialog datagram with
/// no token or R-URI cooperation, except a new INVITE on a caller's own
/// Call-ID (`call_id_reuse` orphan); (2) a retransmitted request a released
/// dialog's agent answered, answered again with the held final (its ACK
/// absorbed for an INVITE's non-2xx), and after it any other in-dialog
/// OPTIONS on a released dialog whose agent keeps answering it after
/// release, a 200 to its source (RFC 3261 §12.2.2 asks for 481);
/// (3) correlation token — an initial
/// INVITE spawning a new leg of a known call, unless its Call-ID was released
/// by a finished call (`released`) or the call's caller has not sent its
/// INVITE yet (`early`); (4) a final to the INVITE an endpoint last sent on a
/// released dialog, answered with the datagrams this returns (its ACK, and for a 2xx
/// the BYE ending the dialog), and a final to a non-INVITE request the
/// released dialog's agent sent absorbed; (5) the answer to a copy the simulated network
/// delivered after the call ended, or the ACK of an echoed final, counted
/// and dropped; (6) where the mux routes by key ([`MuxCore::route_by_key`]),
/// a request outside any dialog, not an ACK and on no released Call-ID,
/// whose key names a live call, delivered to it; (7) a
/// CANCEL nothing held answers, refused with a 481 built from itself; (8)
/// orphan, refused where the mux refuses what reaches no call
/// ([`MuxCore::refuse_uncorrelated`]). The datagram is sniffed once, here,
/// for every step and every watcher.
///
/// [`MuxCore::route_by_key`]: super::MuxCore::route_by_key
/// [`MuxCore::refuse_uncorrelated`]: super::MuxCore::refuse_uncorrelated
fn route(mux: &MuxSocket, pkt: &UdpPacket) -> Vec<(Arc<[u8]>, SocketAddr)> {
    let (raw, src) = (&pkt.raw[..], pkt.src);
    let dg = Datagram::sniff(raw);
    let cid = dg.id().call_id;
    if super::supervision::is_answer(&dg) {
        return Vec::new();
    }
    let mut g = mux.reg.lock().unwrap();

    // 1. Known dialog (Call-ID we minted or already promoted). Clone the
    //    `Delivery` out and RELEASE the registry lock before running the loss
    //    check + retransmit engine (which may send on the socket) — never hold
    //    `reg` across a send.
    if let Some(cid) = cid {
        if let Some(d) = g.by_call_id.get(cid) {
            if d.caller && is_invite_request_buffer(raw) && LegInfo::new(raw).is_initial_invite() {
                mux.stats.orphan(OrphanReason::CallIdReuse, raw);
                return Vec::new();
            }
            let d = d.clone();
            drop(g);
            handle_inbound(mux, &d, &dg, pkt);
            return Vec::new();
        }
    }
    // 2. A retransmission of a request a released dialog's agent answered,
    //    re-answered to its source: the address the SUT sent from, as a UAS
    //    answers to the request's received/rport (RFC 3261 §18.2.2). The call's
    //    loss model went with its endpoints: neither the request nor the
    //    re-answer is dropped.
    if let Some(cid) = cid.filter(|_| !dg.is_response()) {
        let late = g.released_answer(cid, &dg, Instant::now());
        if !matches!(late, LateReply::NotHeld) {
            mux.stats.held_back(RELEASED_REQUEST, raw);
        }
        match late {
            LateReply::Reanswer(answer, repair) => {
                drop(g);
                mux.stats.late_answered.fetch_add(1, Ordering::Relaxed);
                if let Some(repair) = repair {
                    repair.record();
                }
                return vec![(answer, src)];
            }
            LateReply::Refuse => {
                let refused = sniff::refusal(raw, 481, "Call/Transaction Does Not Exist");
                if let Some(refused) = refused {
                    drop(g);
                    mux.stats.late_answered.fetch_add(1, Ordering::Relaxed);
                    return vec![(refused.into(), src)];
                }
            }
            LateReply::Cancel(ok) => {
                drop(g);
                mux.stats.late_answered.fetch_add(1, Ordering::Relaxed);
                return vec![(ok, src)];
            }
            LateReply::Absorbed => return Vec::new(),
            LateReply::NotHeld => {}
        }
    }
    // 3. A new leg of a known call: an INITIAL INVITE whose Call-ID we have not
    //    seen, carrying our per-call token. Only an initial INVITE may spawn a
    //    leg (an in-dialog request with an unknown Call-ID is a stray, never a
    //    new dialog). The token entry is NON-consuming: it persists for the
    //    call's lifetime so re-routes / multi-REFER / re-REFER (further legs of
    //    the same call on this socket) each promote their own dialog.
    if is_invite_request_buffer(raw) {
        if cid.is_some_and(|c| g.is_released(c, Instant::now())) {
            return uncorrelated(mux, OrphanReason::Released, &dg, src);
        }
        let Some(tok) = mux.correlation.token(raw) else {
            return uncorrelated(mux, OrphanReason::NoHeader, &dg, src);
        };
        let tok = g.token_of(tok);
        let Some(slot) = g.by_token.get_mut(&tok) else {
            return uncorrelated(mux, OrphanReason::UnknownToken, &dg, src);
        };
        if !slot.gate.open() {
            mux.stats.orphan(OrphanReason::Early, raw);
            return Vec::new();
        }
        // Receiver selection. A claim-mode slot resolves by the scenario's
        // declared per-leg rules (consumed once; a miss is `unclaimed`, never
        // a misdelivery — even with a single pending receiver). Otherwise the
        // single-receiver socket delivers directly and a shared socket asks
        // the scenario-owned picker (handed the parsed leg). The mux itself
        // reads nothing but the call token — leg routing is the scenario's to
        // own.
        let idx = if slot.claim_mode {
            let claims: Vec<_> =
                slot.receivers.iter().map(|r| r.claim.as_ref().filter(|_| !r.claimed)).collect();
            match resolve_claim(&claims, &LegInfo::new(raw), slot.order_fired) {
                Some(i) => {
                    slot.receivers[i].claimed = true;
                    if matches!(slot.receivers[i].claim, Some(ClaimRule::ArrivalOrder(_))) {
                        slot.order_fired += 1;
                    }
                    i
                }
                None => {
                    mux.stats.unclaimed(raw);
                    tap_unrouted(mux, slot, pkt);
                    return Vec::new();
                }
            }
        } else {
            match slot.receivers.len() {
                0 => {
                    mux.stats.orphan(OrphanReason::NoRoute, raw);
                    return Vec::new();
                }
                1 => 0,
                _ => match &slot.picker {
                    Some(pick) => {
                        // The picker runs while we hold `mux.reg`; isolate it under
                        // `catch_unwind` so a panicking scenario callback degrades to
                        // a `no_route` orphan instead of POISONING the socket's
                        // registry mutex (which would cascade every subsequent
                        // route/bind/drop on this endpoint). It must also not re-enter
                        // the mux (it would self-deadlock on `reg`).
                        let picked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            pick(&LegInfo::new(raw))
                        }));
                        match picked
                            .ok()
                            .and_then(|want| slot.receivers.iter().position(|r| r.label == want))
                        {
                            Some(i) => i,
                            None => {
                                mux.stats.orphan(OrphanReason::NoRoute, raw);
                                tap_unrouted(mux, slot, pkt);
                                return Vec::new();
                            }
                        }
                    }
                    None => {
                        // Several receivers but no picker to disambiguate — a
                        // scenario bug, not a silent first-wins.
                        mux.stats.orphan(OrphanReason::NoRoute, raw);
                        tap_unrouted(mux, slot, pkt);
                        return Vec::new();
                    }
                },
            }
        };
        slot.arrived = true;
        // Snapshot this receiver's delivery state, then (under the same lock)
        // promote token→Call-ID so in-dialog traffic demuxes directly.
        let delivery = {
            let recv = &slot.receivers[idx];
            Delivery {
                caller: false,
                queue: recv.queue.clone(),
                drop: recv.drop.clone(),
                txns: recv.txns.clone(),
                taps: recv.taps.clone(),
                invites: Some(recv.invites.clone()),
                answers: recv.answers.clone(),
            }
        };
        if let Some(cid) = cid {
            let cid: Arc<str> = cid.into();
            slot.receivers[idx].keyset.lock().unwrap().push(Key::CallId(cid.clone()));
            g.by_call_id.insert(cid, delivery.clone());
        }
        drop(g);
        handle_inbound(mux, &delivery, &dg, pkt);
        return Vec::new();
    }
    let late = cid.and_then(|c| g.released_invite(c, Instant::now()));
    let reply = late.map_or(Reply::NotHeld, |held| held.on_final(&dg));
    if !matches!(reply, Reply::NotHeld) {
        mux.stats.held_back(RELEASED_FINAL, raw);
    }
    match reply {
        Reply::Absorbed => return Vec::new(),
        Reply::AckNon2xx(ack, dst) => {
            mux.stats.late_final_acked.fetch_add(1, Ordering::Relaxed);
            return vec![(ack, dst)];
        }
        Reply::Answered(datagrams) => {
            mux.stats.late_answer_ended.fetch_add(1, Ordering::Relaxed);
            return datagrams;
        }
        Reply::NotHeld => {}
    }
    if cid.is_some_and(|c| g.answers_released_request(c, &dg, Instant::now())) {
        mux.stats.late_final_absorbed.fetch_add(1, Ordering::Relaxed);
        return Vec::new();
    }
    if mux.stats.answers_a_copy(dg.id()) {
        mux.stats.copy_answered.fetch_add(1, Ordering::Relaxed);
        return Vec::new();
    }
    let released = cid.is_some_and(|c| g.is_released(c, Instant::now()));
    if mux.strays.by_key() && super::strays::outside_dialog(&dg) && !released {
        if let Some(delivery) = keyed(mux, &mut g, raw, cid) {
            drop(g);
            handle_inbound(mux, &delivery, &dg, pkt);
            return Vec::new();
        }
    }
    if let Some(refused) = refuse_cancel(&dg) {
        drop(g);
        mux.stats.late_answered.fetch_add(1, Ordering::Relaxed);
        return vec![(refused, src)];
    }
    uncorrelated(mux, OrphanReason::Stray, &dg, src)
}

/// The one receiver on this socket of the live call whose key `raw`, a
/// request outside any dialog on a Call-ID no dialog holds, carries, that
/// Call-ID made the
/// receiver's dialog; `None` where no call holds the key, the call takes no
/// leg yet, or it has several receivers here (a leg only a picker or a
/// claim tells apart).
fn keyed(
    mux: &MuxSocket,
    g: &mut SocketRegistry,
    raw: &[u8],
    cid: Option<&str>,
) -> Option<Delivery> {
    let token = g.token_of(mux.correlation.token(raw)?);
    let slot = g.by_token.get(&token).filter(|slot| slot.gate.open())?;
    let [receiver] = slot.receivers.as_slice() else { return None };
    let keyset = receiver.keyset.clone();
    let delivery = Delivery {
        caller: false,
        queue: receiver.queue.clone(),
        drop: receiver.drop.clone(),
        txns: receiver.txns.clone(),
        taps: receiver.taps.clone(),
        invites: Some(receiver.invites.clone()),
        answers: receiver.answers.clone(),
    };
    if let Some(cid) = cid {
        let cid: Arc<str> = cid.into();
        keyset.lock().unwrap().push(Key::CallId(cid.clone()));
        g.by_call_id.insert(cid, delivery.clone());
    }
    Some(delivery)
}

/// `dg`, which reaches no call, counted an orphan for `reason`, and refused
/// to its source where the mux refuses what reaches no call.
fn uncorrelated(
    mux: &MuxSocket,
    reason: OrphanReason,
    dg: &Datagram<'_>,
    src: SocketAddr,
) -> Vec<(Arc<[u8]>, SocketAddr)> {
    mux.stats.orphan(reason, dg.raw());
    if !mux.strays.refused() {
        return Vec::new();
    }
    super::strays::refusal(dg).map(|refused| vec![(refused, src)]).unwrap_or_default()
}

/// Hand one resolved-to-a-call datagram to the app: apply simulated inbound loss
/// (above the retransmit engine, so a lost datagram is truly gone and the peer's
/// retransmit re-delivers it fresh), time it against the call's open exchanges,
/// then let the retransmit engine dedup / stop-resenders / re-answer; a datagram
/// the engine ABSORBS (a duplicate the app must not see) is not enqueued. The
/// app is handed the received bytes themselves, not a copy, with the place the
/// call's copy tap gave their arrival.
fn handle_inbound(mux: &MuxSocket, d: &Delivery, dg: &Datagram<'_>, pkt: &UdpPacket) {
    let _gate = d.txns.as_ref().map(|txns| txns.inbound_gate());
    if d.drop.drops_inbound(dg.id()) {
        mux.stats.dropped_in.fetch_add(1, Ordering::Relaxed);
        // A recorded (sampled) call still shows the arrival on its ladder,
        // tagged as modeled loss — the RFC audit filters it out.
        tap_discard(mux, d, pkt, sip_net::RecvDisposition::LossModel);
        if let Some(taps) = &d.taps {
            taps.on_received(dg, pkt.src, Fate::Lost);
        }
        d.answers.on_request_in(dg);
        return;
    }
    if let Some(taps) = &d.taps {
        taps.on_inbound(dg, pkt.src, Instant::now());
    }
    if dg.id().method == Some("ACK") {
        d.answers.on_ack(dg.id());
    } else {
        d.answers.on_request_in(dg);
    }
    if let Some(invites) = &d.invites {
        invites.on_inbound(dg);
    }
    if let Some(txns) = &d.txns {
        if !txns.on_inbound(dg, pkt.src) {
            // duplicate absorbed (engine did any re-ACK / re-answer)
            tap_discard(mux, d, pkt, sip_net::RecvDisposition::AbsorbedRetransmit);
            return;
        }
    }
    let place = d.taps.as_ref().and_then(|taps| taps.on_received(dg, pkt.src, Fate::Delivered));
    let arrival_ms = mux.clock.now_ms().max(0) as u64;
    let packet = UdpPacket {
        place,
        connection: pkt.connection,
        peer: pkt.peer.clone(),
        ..UdpPacket::unparsed(pkt.raw.clone(), pkt.src, arrival_ms)
    };
    deliver(&mux.stats, &d.queue, packet);
}

/// Report a demuxed-but-discarded datagram to a recorded inbox's delivery tap
/// (no-op — not even an allocation — on the unsampled path).
fn tap_discard(mux: &MuxSocket, d: &Delivery, pkt: &UdpPacket, disp: sip_net::RecvDisposition) {
    if let Some(tap) = d.queue.recv_tap() {
        let arrival_ms = mux.clock.now_ms().max(0) as u64;
        tap(&UdpPacket::unparsed(pkt.raw.clone(), pkt.src, arrival_ms), disp);
    }
}

/// A datagram that CORRELATED to the call (its token matched this slot) but
/// no live logical endpoint accepted it (picker miss / undisambiguated
/// receivers): on a recorded call, still record the arrival — tagged
/// `Unrouted`, rendered on the `ip:port#noendpoint` sub-lane. Uncorrelated
/// datagrams never reach here and stay counter-only, so cross-call noise
/// cannot contaminate a sampled trace.
fn tap_unrouted(mux: &MuxSocket, slot: &CallSlot, pkt: &UdpPacket) {
    let Some(tap) = slot.receivers.first().and_then(|r| r.queue.recv_tap()) else {
        return;
    };
    let arrival_ms = mux.clock.now_ms().max(0) as u64;
    let packet = UdpPacket::unparsed(pkt.raw.clone(), pkt.src, arrival_ms);
    tap(&packet, sip_net::RecvDisposition::Unrouted);
}

fn deliver(stats: &MuxStats, q: &PacketQueue, pkt: UdpPacket) {
    if q.offer(pkt) {
        stats.delivered.fetch_add(1, Ordering::Relaxed);
    } else {
        stats.inbox_drop.fetch_add(1, Ordering::Relaxed);
    }
}

/// Periodic sweep of pending callee legs whose INVITE never arrived. A slot that
/// has seen at least one leg (`arrived`) is left alone — a live call may outlast
/// the pending deadline; its receivers are released on agent `Drop`, not here.
/// Released Call-IDs and cooling keys past their hold deadline go too.
pub(super) async fn reap_loop(
    sockets: Vec<Arc<MuxSocket>>,
    stats: Arc<MuxStats>,
    ttl: Duration,
    cooling: Arc<Mutex<HashMap<String, Instant>>>,
) {
    let mut tick = tokio::time::interval(ttl.max(Duration::from_secs(5)));
    loop {
        tick.tick().await;
        let now = Instant::now();
        cooling.lock().unwrap().retain(|_, deadline| *deadline > now);
        for mux in &sockets {
            let mut g = mux.reg.lock().unwrap();
            g.expire_released(now);
            let expired: Vec<String> = g
                .by_token
                .iter()
                .filter(|(_, s)| !s.arrived && s.deadline <= now)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                if let Some(s) = g.remove_slot(&k) {
                    for r in &s.receivers {
                        r.queue.close();
                        if r.claim.is_some() && !r.claimed {
                            stats.claim_unfired.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    stats.pending_expired.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}
