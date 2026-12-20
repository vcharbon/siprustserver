//! The bulk reclaim of a large partition, measured on the real clock: the
//! longest CPU time one task poll spends, the peak resident set over the
//! stored partition, the longest wait of an out-of-dialog OPTIONS probed
//! every 2 ms through the pass, the whole reclaim's wall time from the ask to
//! the last call armed, and the pass's two lifecycle lines. Each call is
//! answered, its INVITE padded to a stored body of about 5.6 kB, in one of
//! two shapes `RECLAIM_BENCH_SHAPE` names:
//!
//! - `quiet` (the default): the caller's leg alone, its keepalive due a minute
//!   out; the reclaim writes none of them.
//! - `backup-written`: the callee's leg confirmed too, the body at a backup
//!   counter past zero, its keepalive due as it is armed; the reclaim writes
//!   each call once and fires each keepalive.
//!
//! A crate-private test, since it drives the router's own seams; run by hand
//! on a release build:
//!
//! ```text
//! RECLAIM_BENCH_CALLS=90000 RECLAIM_BENCH_SHAPE=backup-written \
//!     cargo test --release -p b2bua --lib -- --ignored \
//!     --exact router::reclaim::bulk::bench::reclaim_bench --nocapture
//! ```
//!
//! The resident set counts freed heap the allocator keeps, so the peak bounds
//! what the pass holds at once from above; compare it run to run.

use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use call::{TimerEntry, TimerKey, TimerType};
use sip_message::{CustomParser, SipMessage, SipParser, SipRequest};
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::config::B2buaConfig;
use crate::router::test_support::{node_on, src, Node, NODE_SIP_ADDR};
use crate::router::ReplCommand;
use crate::store::PartitionRole;

const PROXY: &str = "10.0.0.1:5060";

/// The CPU time each task poll spends while `on`, the longest one kept.
#[derive(Default)]
struct PollCpu {
    on: AtomicBool,
    longest_ns: AtomicU64,
    polls: AtomicU64,
}

thread_local! {
    static POLL_START_NS: Cell<u64> = const { Cell::new(0) };
}

/// The calling thread's CPU time, from its scheduler statistics.
fn thread_cpu_ns() -> u64 {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    text.split_whitespace().next().and_then(|ns| ns.parse().ok()).unwrap_or(0)
}

impl PollCpu {
    fn runtime(self: &Arc<Self>) -> tokio::runtime::Runtime {
        let (before, after) = (self.clone(), self.clone());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .on_before_task_poll(move |_| {
                if before.on.load(Ordering::Relaxed) {
                    POLL_START_NS.with(|s| s.set(thread_cpu_ns()));
                }
            })
            .on_after_task_poll(move |_| {
                if after.on.load(Ordering::Relaxed) {
                    let spent = thread_cpu_ns().saturating_sub(POLL_START_NS.with(Cell::get));
                    after.longest_ns.fetch_max(spent, Ordering::Relaxed);
                    after.polls.fetch_add(1, Ordering::Relaxed);
                }
            })
            .build()
            .expect("the runtime builds")
    }
}

/// A `/proc/self/status` field, in kB.
pub(crate) fn status_kb(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|kb| kb.parse().ok())
        .unwrap_or(0)
}

/// Reset the process's peak resident set to its current one.
fn reset_peak_rss() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// The caller's INVITE of call `n`, with the header set and SDP offer of a
/// carrier trunk's, padded with operator headers: its call's stored body
/// is about 5.6 kB.
fn trunk_invite(n: usize) -> SipRequest {
    let candidates: String = (0..8)
        .map(|k| {
            format!(
                "a=candidate:{k} 1 UDP {prio} 192.0.2.{host} {port} typ host generation 0\r\n",
                prio = 2_130_706_431 - k,
                host = 10 + k,
                port = 30_000 + k
            )
        })
        .collect();
    let sdp = format!(
        "v=0\r\no=- {n} 1 IN IP4 10.0.0.9\r\ns=-\r\nc=IN IP4 10.0.0.9\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8 0 18 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:18 G729/8000\r\na=fmtp:18 annexb=no\r\na=rtpmap:101 telephone-event/8000\r\n\
         a=fmtp:101 0-15\r\na=ptime:20\r\na=maxptime:40\r\na=sendrecv\r\n{candidates}\
         m=video 0 RTP/AVP 96\r\na=inactive\r\n",
        port = 20_000 + n % 10_000
    );
    let operator_headers: String = (0..26)
        .map(|k| {
            format!(
                "X-Route-Hint-{k}: zone=eu-west-{k};trunk=tg{k}-{n};weight={w};\
                 path=edge{k}.example.net/core{k}.example.net;ts=1765000000{k:03}\r\n",
                w = 100 - k
            )
        })
        .collect();
    let raw = format!(
        "INVITE sip:+15550100{n:04}@example.com;user=phone SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-bench{n}\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-upstream{n};received=192.0.2.10\r\n\
         Record-Route: <sip:10.0.0.1:5060;v=3;w_pri=w0;w_bak=w1;e=0;kid=k1;sig=abc;lr>\r\n\
         Record-Route: <sip:192.0.2.10:5060;lr;ftag=alicetag{n}>\r\n\
         Max-Forwards: 68\r\n\
         From: \"Alice\" <sip:+15550199{n:04}@example.com;user=phone>;tag=alicetag{n}\r\n\
         To: <sip:+15550100{n:04}@example.com;user=phone>\r\n\
         Call-ID: bench-{n}-a84b4c76e66710@10.0.0.9\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:+15550199{n:04}@10.0.0.9:5060;transport=udp>\r\n\
         Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, INFO, REFER, NOTIFY\r\n\
         Supported: 100rel, timer, replaces, norefersub\r\n\
         Session-Expires: 1800;refresher=uac\r\n\
         Min-SE: 90\r\n\
         Accept: application/sdp, application/dtmf-relay, multipart/mixed\r\n\
         User-Agent: Example-SBC/4.2.1 build-20261201\r\n\
         History-Info: <sip:+15550100{n:04}@example.com;user=phone>;index=1\r\n\
         History-Info: <sip:+15550100{n:04}@192.0.2.20;user=phone?Reason=SIP%3Bcause%3D302>;index=1.1\r\n\
         Privacy: none\r\n\
         Reason: Q.850;cause=16;text=\"Normal call clearing\"\r\n\
         {operator_headers}\
         Content-Type: application/sdp\r\n\
         Content-Length: {len}\r\n\r\n{sdp}",
        len = sdp.len()
    );
    match CustomParser::new().parse(raw.as_bytes()).expect("the INVITE parses") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("a request"),
    }
}

/// The calls the bench reclaims.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Shape {
    /// The caller's leg alone, the keepalive a minute out, never written.
    Quiet,
    /// Both legs, the backup's counter past zero, the keepalive due.
    BackupWritten,
}

/// Answered call `n` of `w0`'s, backed by `w1`, shaped as `shape` says.
pub(crate) fn answered_trunk_call(n: usize, shape: Shape) -> call::Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let invite = trunk_invite(n);
    let mut call = crate::initial_invite::build_initial_call(&invite, src(), &config, &mut ids, 0);
    *call.a_leg.invite_final_sent_mut() = Some(200);
    call.a_leg.own_tag = Some("b2b-tag".into());
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Confirmed);
    let dialog = call.a_leg.dialogs.confirmed_mut().expect("the caller's dialog");
    dialog.peer_tag = format!("alicetag{n}");
    dialog.peer_cseq = Some(1);
    dialog.remote_target = "sip:alice@10.0.0.9:5060".into();
    let fire_at = match shape {
        Shape::Quiet => 60_000 + i64::try_from(n % 30_000).unwrap_or(0),
        Shape::BackupWritten => 0,
    };
    if shape == Shape::BackupWritten {
        let mut callee = call::testkit::dialled_leg(&format!("b-{n}"), &format!("bobtag{n}"));
        call::testkit::stage_leg(&mut callee, call::LegState::Confirmed);
        call.b_legs.push(callee);
    }
    call.timers.push(TimerEntry {
        key: TimerKey::call(TimerType::Keepalive),
        generation: 1,
        fire_at,
    });
    call
}

/// Store `call` in `w0`'s primary partition, its body at the backup counter
/// `shape` gives it.
async fn store_call(n: &Node, call: &call::Call, shape: Shape) -> usize {
    use crate::store::CallStore;
    let bak_gen = i64::from(shape == Shape::BackupWritten);
    let topology = crate::router::topology_cookie::placement(call)
        .map(|t| crate::store::CallTopology::new(t.pri, t.bak, 1, bak_gen));
    let codec = call::MsgpackCodec::new();
    let body = crate::store::envelope::encode(&codec, topology.as_ref(), call).expect("a body");
    let len = body.len();
    let keys = call::call_index_keys(call);
    let opts = crate::store::PutOpts::default();
    let put = n.store.put_call(
        PartitionRole::Primary,
        "w0",
        &call.call_ref,
        body,
        &keys,
        600_000,
        1,
        bak_gen,
        &opts,
    );
    put.await.expect("the body is stored");
    len
}

/// The proxy's `seq`th out-of-dialog OPTIONS.
fn options(seq: u32) -> Vec<u8> {
    format!(
        "OPTIONS sip:127.0.0.2:5080 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {PROXY};branch=z9hG4bK-keepalive{seq}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:proxy@10.0.0.1>;tag=p{seq}\r\n\
         To: <sip:127.0.0.2:5080>\r\n\
         Call-ID: keepalive{seq}@10.0.0.1\r\n\
         CSeq: {seq} OPTIONS\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn all_armed(n: &Node, calls: usize) -> bool {
    let state = &n.core.router_ctx().state;
    state.active_count() == calls && state.parked().is_empty()
}

#[test]
#[ignore = "bench: a bulk reclaim of a large partition, run by hand"]
fn reclaim_bench() {
    let calls: usize =
        std::env::var("RECLAIM_BENCH_CALLS").ok().and_then(|n| n.parse().ok()).unwrap_or(10_000);
    let shape = match std::env::var("RECLAIM_BENCH_SHAPE").as_deref() {
        Ok("backup-written") => Shape::BackupWritten,
        _ => Shape::Quiet,
    };
    let shape_name = if shape == Shape::BackupWritten { "backup-written" } else { "quiet" };
    let cpu = Arc::new(PollCpu::default());
    cpu.runtime().block_on(async {
        let net = SimulatedSignalingNetwork::new(1);
        let n = node_on(&net, "w0", |_| {}, Vec::new()).await;
        let proxy = net.bind_udp(BindUdpOpts::new(PROXY.parse().unwrap(), 64)).await.unwrap();
        let rss_before_kb = status_kb("VmRSS:");
        let mut body_bytes = 0;
        for i in 0..calls {
            let call = answered_trunk_call(i, shape);
            let len = store_call(&n, &call, shape).await;
            if i == 0 {
                body_bytes = len;
            }
        }
        let rss_seeded_kb = status_kb("VmRSS:");
        reset_peak_rss();

        let (_capture, log) = observe_testkit::test_buffer();
        cpu.on.store(true, Ordering::Relaxed);
        let started = Instant::now();
        n.core.fail_back_sender().expect("a wired node").send(ReplCommand::ReclaimAll).unwrap();
        let (mut probes, mut options_wait) = (0u32, Duration::ZERO);
        while !all_armed(&n, calls) {
            probes += 1;
            let sent = Instant::now();
            proxy.send_to(&options(probes), SocketAddr::from(NODE_SIP_ADDR)).await.unwrap();
            let answer = proxy.recv().await.expect("the OPTIONS is answered");
            assert!(String::from_utf8_lossy(&answer.raw).starts_with("SIP/2.0 200"));
            options_wait = options_wait.max(sent.elapsed());
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let pass = started.elapsed();
        cpu.on.store(false, Ordering::Relaxed);
        let rss_peak_kb = status_kb("VmHWM:");
        let rss_after_kb = status_kb("VmRSS:");

        println!("reclaim_bench calls={calls} shape={shape_name} body_bytes={body_bytes}");
        println!(
            "  longest_poll_cpu_ms={:.1} polls={} pass_wall_ms={} options_probes={probes} \
             longest_options_wait_ms={}",
            cpu.longest_ns.load(Ordering::Relaxed) as f64 / 1e6,
            cpu.polls.load(Ordering::Relaxed),
            pass.as_millis(),
            options_wait.as_millis()
        );
        println!(
            "  rss_mb: before_seed={} seeded={} peak_in_pass={} after_pass={} \
             (peak - seeded = {}, after - seeded = {})",
            rss_before_kb / 1024,
            rss_seeded_kb / 1024,
            rss_peak_kb / 1024,
            rss_after_kb / 1024,
            rss_peak_kb.saturating_sub(rss_seeded_kb) / 1024,
            rss_after_kb.saturating_sub(rss_seeded_kb) / 1024,
        );
        for line in log.lines().iter().filter(|l| l.contains("reclaim")) {
            println!("  {line}");
        }
    });
}
