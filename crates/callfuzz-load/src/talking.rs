//! The audio beside each cell call of a load run ([`loadgen::Beside`]): its
//! two parties' media endpoints bound for the call alone on their own IP
//! addresses, and what they heard written under the run's directory as the
//! call ends, a line of [`AUDIO`] per call and the figures of each call that
//! failed or could not be judged in [`REPORTS`]. A port that does not bind
//! places no call.

use std::fs::File;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use callfuzz::heard::{Line, AUDIO};
use callfuzz::out::seed_text;
use futures::FutureExt;
use loadgen::{Beside, BesideCall, Starting};
use pivot_replay::spec::JudgedBy;
use scenario_harness::AgentBinder;
use sip_net::SignalingNetwork;

use crate::audio::{Audio, Heard, SrtpEnds, CALLEE, CALLER};
use crate::cells::{Cells, CELL_ID};
use crate::lateness::Lateness;

/// The directory, under the run's, of the figures `<seed>.json`.
pub const REPORTS: &str = "media";

/// The first port of the calls' blocks, all of them below the host's
/// ephemeral ports.
const FIRST_PORT: u16 = 10_000;
/// The ports of a call: the RTP and RTCP pair of each party, of the stranger
/// beside it and of the port one of them moves to, and the video ports they
/// state ten above.
const BLOCK: u16 = 20;
/// The blocks, taken in turn: the calls that go on at once are fewer.
const BLOCKS: u16 = 1_000;

/// How long a call's parties listen on once an answered call ended, past what
/// a listener may miss.
const LISTENS_ON: Duration = Duration::from_millis(600);

/// What runs the audio of a run's cell calls.
pub struct Talking {
    cells: Arc<Cells>,
    by: JudgedBy,
    within_ms: Option<u64>,
    srtp: SrtpEnds,
    network: Arc<dyn SignalingNetwork>,
    kept: Arc<Kept>,
    blocks: AtomicU16,
    /// Kept from the first call on.
    lateness: OnceLock<Arc<Lateness>>,
}

impl Talking {
    /// The audio of the calls of `cells`, bound on `network`, judged `by`,
    /// its files under `dir`, made where it is not there.
    pub fn new(
        cells: Arc<Cells>,
        by: JudgedBy,
        network: Arc<dyn SignalingNetwork>,
        dir: &Path,
    ) -> Result<Self, String> {
        let path = dir.join(AUDIO);
        let made = std::fs::create_dir_all(dir).and_then(|()| File::create(&path));
        let lines = made.map_err(|e| format!("{}: {e}", path.display()))?;
        let kept = Arc::new(Kept { dir: dir.to_path_buf(), lines: Mutex::new(lines) });
        let (blocks, lateness) = (AtomicU16::new(0), OnceLock::new());
        let srtp = SrtpEnds::default();
        Ok(Self { cells, by, within_ms: None, srtp, network, kept, blocks, lateness })
    }

    /// This, a call failing where a listener waits longer than `within_ms` after
    /// a change, where that is stated.
    pub fn holding_within(self, within_ms: Option<u64>) -> Self {
        Self { within_ms, ..self }
    }

    /// This, the media of the parties `srtp` names SRTP, in every call.
    pub fn secured(self, srtp: SrtpEnds) -> Self {
        Self { srtp, ..self }
    }

    fn next_block(&self) -> u16 {
        FIRST_PORT + self.blocks.fetch_add(1, Ordering::Relaxed) % BLOCKS * BLOCK
    }
}

impl Beside for Talking {
    fn network(&self) -> Arc<dyn SignalingNetwork> {
        self.network.clone()
    }

    fn start(&self, call: &Starting<'_>) -> Result<Option<Box<dyn BesideCall>>, String> {
        if call.id != CELL_ID {
            return Ok(None);
        }
        let number = self.cells.number_of(call.token);
        let Some(drawn) = self.cells.audio_of(self.cells.seed_at(number)) else {
            return Ok(None);
        };
        let drawn = drawn.numbered(number);
        if !call.binder.is_recording() {
            return Err("its audio is judged off its recording, and it is not recorded".into());
        }
        let callee = call.callees.iter().find(|(role, _)| *role == CALLEE);
        let (_, callee) = callee.ok_or("it has no callee")?;
        let agents = [(CALLER, call.caller), (CALLEE, callee)];
        let (caller, callee) = (call.caller.addr(), callee.addr());
        let (ips, port) = ((caller.ip(), callee.ip()), self.next_block());
        let (clock, srtp) = (call.clock.clone(), &self.srtp);
        let bound = Audio::bind_secured(call.binder, drawn, ips, port, clock, self.by, srtp);
        let audio = bound.now_or_never().ok_or("its media sockets do not bind at once")??;
        for (role, agent) in agents {
            if let Some(by) = audio.describes(role) {
                agent.described_by(by);
            }
        }
        let ports: Vec<u16> = audio.addresses().iter().map(|(_, at)| at.port() - port).collect();
        if !matches!(ports[..], [0, 4] | [0, 6, 4] | [0, 4, 8]) {
            return Err(format!("a port of its block {port} is taken: it got {ports:?}"));
        }
        let tap = audio.tap();
        call.binder.watch_sip(move |seen| {
            let role = [(caller, CALLER), (callee, CALLEE)].into_iter().find(|r| r.0 == seen.at);
            if let Some((_, role)) = role {
                tap.datagram(role, seen.sent, seen.wire);
            }
        });
        let (token, within_ms, kept) = (call.token.into(), self.within_ms, self.kept.clone());
        let lateness = self.lateness.get_or_init(|| Lateness::watched(call.clock.clone())).clone();
        let since_ms = u64::try_from(call.clock.now_ms()).unwrap_or(0);
        Ok(Some(Box::new(Talk { token, within_ms, audio, kept, lateness, since_ms })))
    }
}

/// The audio of one call going on.
struct Talk {
    token: String,
    within_ms: Option<u64>,
    audio: Audio,
    kept: Arc<Kept>,
    lateness: Arc<Lateness>,
    /// When the call began.
    since_ms: u64,
}

#[async_trait]
impl BesideCall for Talk {
    fn media(&self) -> Vec<(&'static str, SocketAddr)> {
        self.audio.addresses()
    }

    async fn ended(self: Box<Self>, binder: &AgentBinder) {
        let Self { token, within_ms, audio, kept, lateness, since_ms } = *self;
        if audio.tap().answered() {
            tokio::time::sleep(LISTENS_ON).await;
        }
        let ended = audio.stop().await.stalled(lateness.since(since_ms));
        let (trace, negotiated) = (binder.media_trace(), binder.negotiated_media());
        let heard = move || ended.judged(&trace, negotiated).held_within(within_ms);
        let judged = move || kept.write(&token, heard());
        let written = tokio::task::spawn_blocking(judged).await;
        written.expect("the call is judged").expect("what its parties heard is written");
    }
}

/// Where what the parties of the run's calls heard is written.
struct Kept {
    dir: PathBuf,
    lines: Mutex<File>,
}

impl Kept {
    /// Write what the parties of the call `token` heard; nothing for a call
    /// that was not built.
    fn write(&self, token: &str, heard: Heard) -> std::io::Result<()> {
        let drawn = callfuzz::drawn().lock().unwrap_or_else(PoisonError::into_inner);
        let Some((seed, call_id)) = drawn.get(token).map(|d| (d.seed, d.call_id.clone())) else {
            return Ok(());
        };
        drop(drawn);
        let Heard {
            talked,
            too_short,
            held,
            carried,
            charged,
            findings,
            unverified,
            changes,
            unmeasured_ms,
            within_ms,
            generator_late_ms,
            report,
        } = heard;
        if let Some(report) = report.filter(|_| !(findings.is_empty() && unverified.is_empty())) {
            let reports = self.dir.join(REPORTS);
            std::fs::create_dir_all(&reports)?;
            let text = serde_json::to_string_pretty(&report)?;
            std::fs::write(reports.join(format!("{}.json", seed_text(seed))), text + "\n")?;
        }
        let line = Line {
            call_id,
            talked,
            too_short,
            held,
            carried,
            charged,
            changes,
            unmeasured_ms,
            within_ms,
            generator_late_ms,
            unverified,
            findings,
        };
        let line = serde_json::to_string(&line)?;
        writeln!(self.lines.lock().unwrap_or_else(PoisonError::into_inner), "{line}")
    }
}

#[cfg(test)]
#[path = "talking_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "talking/secured_tests.rs"]
mod secured_tests;

#[cfg(test)]
#[path = "talking/refused_tests.rs"]
mod refused_tests;
