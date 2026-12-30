//! **A request over TCP or TLS for a call its worker has not restored yet.** A worker that
//! came back leaves a datagram for the restored call to answer by its next copy. Nobody sends
//! what came on a connection again, so its sender is told to come back.
//!
//! ```text
//!   alice ── INFO ── proxy ══link══ b1, back and not ready ── 500, Retry-After
//!   alice ── INFO ── proxy ══link══ b1, the call restored ── bob
//! ```
//!
//! Beyond the failover sweep: the proxy reads the worker alive before it is ready.

use std::time::Duration;

use failover_harness::cluster::{Cluster, OUTSIDE};
use failover_harness::sweep::BOB;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_proxy::registry::WorkerHealth;

use crate::call_over_connections::{at, ends_clean, to, OVER};
use crate::call_terminate_on_backup::{ANSWER, OFFER};

#[tokio::test(start_paused = true)]
async fn a_request_ahead_of_the_restore_is_told_to_come_back() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-ahead-of-the-restore");
        let mut cluster = Cluster::start_over(transport, &name, &to(BOB, "udp"), &[alices]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let (owner, backup) = failover_harness::worker_ordinals(uas.request());
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        cluster.fh.advance(Duration::from_secs(2)).await;

        cluster.kill_and_depart(&owner);
        cluster.fh.partition(&owner, &backup);
        let now = cluster.reboot(&owner).await;
        cluster.fh.readmit(&owner, now);
        cluster.proxy.set_health(&owner, WorkerHealth::Alive);
        assert!(!cluster.node(&owner).is_ready(), "{named}: it has restored nothing yet");
        let mut info = dialog.request(InDialogMethod::Info, None).await;
        let later = info.expect(500).await;
        assert!(later.raw(HeaderName::RetryAfter).next().is_some(), "{named}");

        cluster.fh.heal(&owner, &backup);
        cluster.fh.advance(Duration::from_secs(10)).await;
        let mut info = dialog.request(InDialogMethod::Info, None).await;
        bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}
