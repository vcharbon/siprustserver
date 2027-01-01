//! A callee of plain RTP and a caller whose stream is SRTP: the callee
//! refuses the stream (RFC 3264 §6), and sends nothing on it.

use std::sync::atomic::AtomicU64;

use scenario_harness::faulty_relay::Fault;

use super::tests::{run_of, PLAIN};
use super::*;
use crate::audio::SrtpEnd;

/// Counts the datagrams the parties send.
#[derive(Default)]
struct Sent(AtomicU64);

impl Fault for Sent {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Some(dst)
    }
}

#[tokio::test(start_paused = true)]
async fn a_callee_sends_no_audio_on_a_stream_it_refused() {
    let srtp = SrtpEnds { caller: Some(SrtpEnd::default()), called: None };
    let sent = Arc::new(Sent::default());
    let ran = run_of("refused", (PLAIN, srtp), sent.clone(), &[]).await;
    assert!(ran.lines.iter().all(|line| line.talked), "{:?}", ran.lines);
    assert_eq!(sent.0.load(Ordering::Relaxed), 0, "nothing crosses a refused stream");
    std::fs::remove_dir_all(&ran.dir).unwrap();
}
