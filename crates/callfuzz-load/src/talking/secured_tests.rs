//! The audio of a run's calls whose parties' media is SRTP, the keys crossing
//! the B2BUA in the parties' own descriptions.

use std::sync::atomic::AtomicU64;

use scenario_harness::faulty_relay::Fault;

use super::tests::{run_of, Sound, PLAIN};
use super::*;
use crate::audio::{SrtpEnd, SrtpSuite};

/// An RTP packet of 20 ms of G.711, not protected.
const PLAIN_LEN: usize = 12 + 160;

/// Counts the datagrams of voice the parties send, and those not protected.
#[derive(Default)]
struct Counted {
    voice: AtomicU64,
    plain: AtomicU64,
}

impl Fault for Counted {
    fn written(&self, _dst: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() >= PLAIN_LEN {
            self.voice.fetch_add(1, Ordering::Relaxed);
        }
        if wire.len() == PLAIN_LEN {
            self.plain.fetch_add(1, Ordering::Relaxed);
        }
        None
    }
}

/// Spoils one octet of each datagram of voice.
struct Spoils;
impl Fault for Spoils {
    fn written(&self, _dst: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        let mut wire = wire.to_vec();
        *wire.get_mut(PLAIN_LEN - 1)? ^= 1;
        Some(wire)
    }
}

fn both(suites: &[SrtpSuite]) -> SrtpEnds {
    let end = Some(SrtpEnd { suites: suites.to_vec() });
    SrtpEnds { caller: end.clone(), called: end }
}

/// Under each suite, and under each change a call makes of its session, the
/// parties hear each other whole and nothing crosses the fabric in clear.
#[tokio::test(start_paused = true)]
async fn the_calls_of_a_run_talk_under_srtp() {
    let changing = |then: &str| PLAIN.replace("then=bye", &format!("then={then}"));
    let suites = SrtpSuite::ALL;
    for (name, filter, srtp) in [
        ("secured-any", PLAIN.to_string(), both(&[])),
        ("secured-256", PLAIN.to_string(), both(&suites[..1])),
        ("secured-128", PLAIN.to_string(), both(&suites[1..2])),
        ("secured-cm", PLAIN.to_string(), both(&suites[2..])),
        ("secured-reinvite", changing("reinvite"), both(&[])),
        ("secured-hold", changing("hold"), both(&[])),
    ] {
        let counted = Arc::new(Counted::default());
        let ran = run_of(name, (&filter, srtp), counted.clone(), &[]).await;
        assert_eq!(ran.clauses(), [[""; 0]; 4], "{name}: {:?}", ran.lines);
        assert!(ran.lines.iter().all(|line| line.talked), "{name}: {:?}", ran.lines);
        let (voice, plain) = (&counted.voice, &counted.plain);
        assert!(voice.load(Ordering::Relaxed) > 100, "{name}: they talk");
        assert_eq!(plain.load(Ordering::Relaxed), 0, "{name}: voice in clear");
        std::fs::remove_dir_all(&ran.dir).unwrap();
    }
}

/// A call whose packets do not authenticate is heard as silence, and says so.
#[tokio::test(start_paused = true)]
async fn a_call_whose_packets_are_spoilt_says_they_did_not_authenticate() {
    let ran = run_of("spoilt", (PLAIN, both(&[])), Arc::new(Spoils), &[]).await;
    for clauses in ran.clauses() {
        assert!(clauses.contains(&"media-not-secured"), "{:?}", ran.lines);
        assert!(clauses.contains(&"media-lost"), "{:?}", ran.lines);
    }
    std::fs::remove_dir_all(&ran.dir).unwrap();
}

/// A callee of plain RTP refuses the stream offered under SRTP (RFC 3264
/// §6): the caller hears nothing, no key having been stated to refuse.
#[tokio::test(start_paused = true)]
async fn a_caller_whose_secured_stream_is_refused_hears_nothing() {
    let srtp = SrtpEnds { called: None, ..both(&[]) };
    let ran = run_of("half", (PLAIN, srtp), Arc::new(Sound), &[]).await;
    for clauses in ran.clauses() {
        assert!(clauses.contains(&"media-lost"), "{:?}", ran.lines);
        assert!(!clauses.contains(&"media-key-refused"), "{:?}", ran.lines);
    }
    std::fs::remove_dir_all(&ran.dir).unwrap();
}
