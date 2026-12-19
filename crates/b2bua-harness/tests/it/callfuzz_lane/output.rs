//! Where this lane's run lands and how its calls read in it: the run's
//! directory and commands, and each call's recorded wire as the datagrams of
//! `messages.jsonl`, each on the leg of the party it travels to or from and
//! marked with what the lossy network did to it.

use std::net::SocketAddr;
use std::path::PathBuf;

use callfuzz::out::{seed_text, Commands, Datagram, Fault};
use scenario_harness::SIMULATED_TRANSIT_DELAY_MS;
use sip_net_testkit::{RecordedSipEntry, RecvNote};

/// The knobs a run sets that a replay of one of its calls leaves out: the
/// replay states its own count and seed, and writes to its own directory.
const RUN_KNOBS: [&str; 5] =
    ["CALLFUZZ_CALLS", "CALLFUZZ_FROM", "CALLFUZZ_SEED", "CALLFUZZ_CALL_SEED", "CALLFUZZ_OUT"];

/// The run's directory: `CALLFUZZ_OUT`, or one per batch under the test
/// target's scratch directory, named by the run seed, its first call and its
/// count (a replayed call by its seed).
pub(super) fn run_dir(seed: u64, from: u64, calls: u64, call_seed: Option<u64>) -> PathBuf {
    if let Some(dir) = std::env::var_os("CALLFUZZ_OUT") {
        return PathBuf::from(dir);
    }
    let name = match call_seed {
        Some(call) => format!("call-{}", seed_text(call)),
        None => format!("run-{}-{from}+{calls}", seed_text(seed)),
    };
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("callfuzz").join(name)
}

/// The ladder printed through `callfuzz-out`, and the call replayed alone
/// under every knob this run states but its count, seed and directory.
pub(super) fn commands() -> Commands {
    let mut knobs: Vec<String> = std::env::vars()
        .filter(|(k, _)| k.starts_with("CALLFUZZ_") && !RUN_KNOBS.contains(&k.as_str()))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    knobs.sort();
    let knobs = knobs.iter().map(|k| format!("{k} ")).collect::<String>();
    Commands {
        ladder: Some("cargo run -q -p callfuzz --bin callfuzz-out -- ladder {dir} {seed}".into()),
        replay: Some(format!(
            "CALLFUZZ_CALLS=1 CALLFUZZ_CALL_SEED={{seed}} {knobs}cargo nextest run -p b2bua-harness \
             --no-capture fuzzed_calls_through_the_b2bua"
        )),
    }
}

/// The datagrams of `entries`, a call's wire: each on the leg of the party
/// of `parties` on the far side of the B2BUA at `sut`; a copy the loss model
/// dropped is `dropped`, one delivered past the fabric's transit `late`.
pub(super) fn datagrams(
    entries: &[RecordedSipEntry],
    sut: SocketAddr,
    parties: &[(SocketAddr, &str)],
) -> Vec<Datagram> {
    let leg = |e: &RecordedSipEntry| {
        let far = if e.from == sut { e.to } else { e.from };
        parties.iter().find(|(a, _)| *a == far).map_or(far.to_string(), |(_, n)| n.to_string())
    };
    entries
        .iter()
        .map(|e| Datagram {
            t_ms: e.sent_ms,
            leg: leg(e),
            src: e.from,
            dst: e.to,
            fault: fault(e),
            raw: e.raw.clone(),
        })
        .collect()
}

fn fault(e: &RecordedSipEntry) -> Option<Fault> {
    match (e.delivered, e.recv_note, e.received_ms) {
        (false, Some(RecvNote::LossModel), _) => Some(Fault::Dropped),
        (true, _, Some(at)) if at > e.sent_ms + SIMULATED_TRANSIT_DELAY_MS => Some(Fault::Late),
        _ => None,
    }
}
