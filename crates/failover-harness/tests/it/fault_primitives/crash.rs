//! A crash, the parent's fault primitive for a process's death: nothing
//! leaves the node after it, and none of what it left in transit lands.

use std::time::Duration;

use failover_harness::{worker_ordinals, WorkerHealth};
use ha_harness::frame_summary;
use repl_net::frame::{Frame, Partition};
use repl_net_testkit::{CapturedFrame, Direction};

use super::{
    find_backed_up_ref, last_marker_seq, listen_of, owned_by, reboot_and_ready, settle_to_one_cdr,
    spawn_cluster, split_mut, Cluster, ANSWER, OFFER,
};

/// **A crash stops every frame and datagram from the node.** After `crash()`
/// no frame is sent from any address the node owned and no datagram leaves
/// its SIP address; it serves nothing; the peer sees the node's stream close.
/// The caller's BYE fails over to the survivor, which discharges the call of
/// the departed node; the node reboots, and the call ends with one CDR.
#[tokio::test(start_paused = true)]
async fn crash_stops_every_frame_and_datagram_from_the_node() {
    let name = "fault-crash-stops-everything";
    let Cluster { mut fh, alice, bob, proxy, mut w_b1, mut w_b2 } = spawn_cluster(name).await;

    // ── an established, replicated call ──────────────────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, _bak_ord) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let call_ref = find_backed_up_ref(survivor, &pri_ord).await;
    assert!(primary.serves(&call_ref), "the primary serves the call");
    assert!(
        survivor.flow_caught_up(&pri_ord, Partition::Bak),
        "the primary's puller is connected to the survivor and caught up",
    );
    let owned = owned_by(&fh.repl_report(), &pri_ord);
    assert!(owned.len() >= 2, "the primary owns its lane and its pullers' locals: {owned:?}");
    let pri_sip = primary.sip_addr();

    // ── the crash ────────────────────────────────────────────────────────────
    fh.mark(&pri_ord, None, "crash", "the serving node dies");
    let crash_seq = last_marker_seq(&fh);
    primary.crash();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    survivor.simulate_peer_removed(&pri_ord);
    fh.advance(Duration::from_secs(2)).await;

    // ── the caller ends the call: the survivor takes it over ─────────────────
    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(2)).await;

    // ── nothing left the dead node since the marker ──────────────────────────
    let report = fh.repl_report();
    let sent_by_dead: Vec<&CapturedFrame> = report
        .frames
        .iter()
        .filter(|f| f.seq > crash_seq && f.dir == Direction::Sent && owned.contains(&f.from))
        .collect();
    assert!(
        sent_by_dead.is_empty(),
        "the crashed {pri_ord} sent {} frame(s) after the crash; the first: {:?}",
        sent_by_dead.len(),
        sent_by_dead.first().map(|f| format!("{} → {}: {}", f.from, f.to, frame_summary(&f.frame))),
    );
    let sip_from_dead: Vec<sip_net_testkit::RecordedSipEntry> =
        fh.sip_entries().into_iter().filter(|e| e.seq > crash_seq && e.from == pri_sip).collect();
    assert!(
        sip_from_dead.is_empty(),
        "the crashed {pri_ord} sent {} datagram(s) after the crash; the first: {}",
        sip_from_dead.len(),
        sip_from_dead[0].start_line(),
    );
    assert!(!primary.serves(&call_ref), "a crashed node serves nothing");
    assert!(!primary.is_ready(), "a crashed node is not ready");
    assert!(
        !survivor.flow_caught_up(&pri_ord, Partition::Bak),
        "the survivor saw the dead node's stream close",
    );

    // ── reboot: the ended call is discharged once ───────────────────────────
    fh.advance(Duration::from_secs(30)).await;
    reboot_and_ready(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    let reboot_seq = last_marker_seq(&fh);
    let report = fh.repl_report();
    let pri_listen = listen_of(&report, &pri_ord);
    let reopened = report.frames.iter().any(|f| {
        f.seq > reboot_seq
            && f.dir == Direction::Sent
            && f.to == pri_listen
            && matches!(&f.frame, Frame::PullRequest { caller, .. } if caller != &pri_ord)
    });
    assert!(reopened, "the survivor's puller opened a fresh stream to the rebooted node");
    fh.advance(Duration::from_secs(10)).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    drop((w_b1, w_b2, proxy));
}

/// **A crash delivers nothing its node left in transit.** The primary's
/// frames to the survivor take 400 ms; at the crash some are still on the
/// wire. A process that died speaks no more: the survivor receives no frame
/// from any address the node owned after the crash, and reads its stream
/// ended. The caller's BYE fails over to the survivor, the node reboots, and
/// the call ends with one CDR.
#[tokio::test(start_paused = true)]
async fn a_crash_delivers_none_of_the_frames_its_node_left_in_transit() {
    let name = "fault-crash-drops-frames-in-transit";
    let Cluster { mut fh, alice, bob, proxy, mut w_b1, mut w_b2 } = spawn_cluster(name).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (pri_ord, bak_ord) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    fh.advance(Duration::from_millis(500)).await;
    fh.delay(&pri_ord, &bak_ord, 400);
    fh.advance(Duration::from_millis(1_250)).await;
    let (primary, survivor) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    let call_ref = find_backed_up_ref(survivor, &pri_ord).await;
    let owned = owned_by(&fh.repl_report(), &pri_ord);

    fh.mark(&pri_ord, None, "crash", "the serving node dies, frames of its on the wire");
    let crash_seq = last_marker_seq(&fh);
    let report = fh.repl_report();
    let before = |f: &&CapturedFrame| f.seq < crash_seq;
    let sent =
        report.frames.iter().filter(before).filter(|f| {
            f.dir == Direction::Sent && owned.contains(&f.from) && !owned.contains(&f.to)
        });
    let landed = report.frames.iter().filter(before).filter(|f| {
        f.dir == Direction::Received && owned.contains(&f.to) && !owned.contains(&f.from)
    });
    assert!(sent.count() > landed.count(), "a frame of the node is in transit at the crash");
    primary.crash();
    proxy.set_health(&pri_ord, WorkerHealth::Dead);
    survivor.simulate_peer_removed(&pri_ord);
    fh.advance(Duration::from_secs(1)).await;

    let report = fh.repl_report();
    let from_dead: Vec<&CapturedFrame> = report
        .frames
        .iter()
        .filter(|f| f.seq > crash_seq && f.dir == Direction::Received && owned.contains(&f.to))
        .collect();
    assert!(
        from_dead.is_empty(),
        "the survivor received {} frame(s) of the crashed {pri_ord}; the first: {:?}",
        from_dead.len(),
        from_dead.first().map(|f| format!("{} → {}: {}", f.to, f.from, frame_summary(&f.frame))),
    );
    assert!(
        !survivor.flow_caught_up(&pri_ord, Partition::Bak),
        "the survivor reads the dead node's stream ended",
    );

    scenario_harness::callflow::hangup(&mut dialog, &bob).await;
    fh.advance(Duration::from_secs(30)).await;
    reboot_and_ready(&mut fh, primary, survivor, &pri_ord, &proxy).await;
    fh.advance(Duration::from_secs(10)).await;
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    drop((w_b1, w_b2, proxy));
}
