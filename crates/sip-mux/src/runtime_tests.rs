//! A mux bound on one runtime serves calls run on runtimes of their own: the
//! shape of a batch whose multi-thread runtime binds the sockets and whose
//! cells each run on a current-thread runtime of their own OS thread. Real
//! UDP on loopback, the real clock: a paused clock belongs to one runtime, so
//! the mux's deadlines and a cell's timers sit on one paused timeline only
//! when they share a runtime.
//!
//! What it proves holds on two conditions. The batch's runtime is a
//! multi-thread one: its workers drive the sockets while the batch's own
//! thread waits on the cells. The cells run neither the retransmit engine
//! nor network faults, whose tasks spawn on the cell's runtime and die with
//! it: those across runtimes stay unproven.

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use scenario_harness::callflow::{self, ANSWER_SDP, OFFER_SDP};
use scenario_harness::loadbind::AgentBinder;
use sip_clock::Clock;

use super::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};

const RECV: Duration = Duration::from_secs(10);
const HEADER: &str = "X-Cell";
const CONCURRENT_CELLS: u64 = 4;
const DATAGRAMS_PER_CALL: u64 = 5;

/// One cell: its own current-thread runtime places one call from a caller
/// on the shared caller socket to a callee on the shared called socket,
/// correlated by the relayed header, and hangs it up. A cell of even ordinal
/// records its wire, and its recorder holds each datagram sent, each taken.
fn run_cell(core: Arc<MuxCore>, caller: SocketAddr, called: SocketAddr, ordinal: u64) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        let token = format!("cell{ordinal}");
        let routing = CallRouting::new(token.clone()).leg(called, "bob");
        let record = ordinal.is_multiple_of(2);
        let binder =
            AgentBinder::mux(Arc::new(core.network(routing)), Clock::system(), RECV, record);
        binder.seed_ids(ordinal + 1);
        binder.call_id_nonce(&token);
        let alice = binder.agent("alice", &caller.to_string()).await;
        let bob = binder.agent("bob", &called.to_string()).await;
        let mut call = alice
            .invite(&bob)
            .with_sdp(OFFER_SDP)
            .with_header(HEADER, &token)
            .through(called)
            .send()
            .await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        callflow::hangup(&mut dialog, &bob).await;
        if record {
            let entries = binder.recorded_entries();
            let taken = entries.iter().filter(|entry| entry.delivered).count() as u64;
            let seen = (entries.len() as u64, taken);
            assert_eq!(seen, (DATAGRAMS_PER_CALL, DATAGRAMS_PER_CALL), "cell {ordinal}");
        }
    });
}

fn spawn_cell(
    core: &Arc<MuxCore>,
    caller: SocketAddr,
    called: SocketAddr,
    ordinal: u64,
) -> std::thread::JoinHandle<()> {
    let core = core.clone();
    std::thread::spawn(move || run_cell(core, caller, called, ordinal))
}

/// Four cells at once, then a fifth after they ended, each on its own
/// runtime and thread, over sockets the batch's runtime bound and drives:
/// every datagram of every call reaches its own call, none is an orphan, and
/// the registry is empty once the cells ended.
#[test]
fn cells_on_runtimes_of_their_own_share_the_batch_runtimes_sockets() {
    let batch =
        tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let callers: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let called: SocketAddr = "127.0.0.2:0".parse().unwrap();
    let core = batch
        .block_on(MuxCore::bind(
            vec![
                EndpointSpec { addr: callers, role: Role::Caller },
                EndpointSpec { addr: called, role: Role::Callee },
            ],
            Correlation::header(HEADER),
            64,
            8,
            RECV,
            Clock::system(),
        ))
        .unwrap();
    let caller = core.local_addr(callers).unwrap();
    let called = core.local_addr(called).unwrap();

    let cells: Vec<_> =
        (0..CONCURRENT_CELLS).map(|ordinal| spawn_cell(&core, caller, called, ordinal)).collect();
    for cell in cells {
        cell.join().expect("a concurrent cell failed");
    }
    spawn_cell(&core, caller, called, CONCURRENT_CELLS).join().expect("the later cell failed");

    let stats = core.stats();
    assert_eq!(stats.orphans_total(), 0, "orphans: {:?}", stats.samples());
    let every_datagram = (CONCURRENT_CELLS + 1) * DATAGRAMS_PER_CALL;
    assert_eq!(delivered_once_counted(&core, every_datagram), every_datagram);
    assert_eq!(core.registry_size(), 0, "a cell's keys outlived it");
}

/// The mux's count of deliveries once it reached `count`, or when [`RECV`]
/// passed: a datagram is counted after its call's inbox took it, so a cell
/// may take its last datagram and end before that datagram is counted.
fn delivered_once_counted(core: &MuxCore, count: u64) -> u64 {
    let deadline = std::time::Instant::now() + RECV;
    loop {
        let delivered = core.stats().delivered.load(Relaxed);
        if delivered >= count || std::time::Instant::now() >= deadline {
            return delivered;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
