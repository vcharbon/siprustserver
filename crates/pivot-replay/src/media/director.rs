//! The endpoints of shape mode and what drives them. Before the run, one
//! player per leg that carries media, bound through the binder's outside
//! media view on the IP of the endpoint the leg's actor rides, at an RTP
//! port pair from the lane's book (a pair the host refuses passed over):
//! the booking writes that IP and port into the leg's descriptions. During
//! the run, the recording's tap ([`LegTap`]) drives each leg:
//!
//! - the system's description on the leg (the first audio stream of a body
//!   it sent there) is where the leg's media goes from then on;
//! - a stream starts `start.after_us` after its `start.step` met its
//!   datagram, the first time it did; a stream due while the system has
//!   stated no address on the leg yet waits for one, and the wait is noted;
//! - a later stream replaces what is left of the one before, under a new
//!   SSRC (RFC 3550 §8);
//! - the leg's media ends at its dialog's end: a BYE either way, a CANCEL,
//!   or a failure final to its INVITE before any 2xx.
//!
//! The endpoint sends RTCP reports at the interval of the first played
//! stream that had RTCP. [`Director::finish`] ends every leg's media and
//! hands back what was played; the players go with it, sending nothing
//! more, no RTCP BYE among it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use media_harness::player::{Player, PlayerConfig, Script, Verb};
use media_harness::{reference_clip, ClipName};
use pivot_interpreter::{Booking, Dir, LegTap};
use scenario_harness::AgentBinder;
use sip_clock::Clock;
use sip_message::sdp_stream::first_audio_stream;
use sip_message::sniff;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::plan::{LegPlan, Played};
use super::script::script;
use crate::Failure;

/// How many port pairs past the book's next one a leg's endpoint tries
/// before the cell is refused.
const PAIRS_TRIED: u16 = 64;

/// The voices the legs say, in the document's leg order, round.
const VOICES: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

/// The report interval of a stream whose RTCP had one compound.
const REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// An address the system stated on a leg: where its RTP and RTCP go, from
/// the recording's instant `at_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stated {
    pub rtp: SocketAddr,
    pub rtcp: Option<SocketAddr>,
    pub at_ms: u64,
}

/// What became of one stream an endpoint was to play.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// It played, after waiting `waited_ms` past its due instant for the
    /// system to state an address on the leg (0 where one was stated), and
    /// `replaced` the stream before it while that one still had packets to
    /// send.
    Played { index: usize, waited_ms: u64, replaced: Option<usize> },
    /// Its leg's dialog ended before it was due, or while it waited.
    Ended { index: usize },
}

/// What one leg's endpoint did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegRun {
    pub plan: LegPlan,
    /// Where the endpoint sent and took the leg's media.
    pub local: SocketAddr,
    /// Each address the system stated on the leg, in order.
    pub stated: Vec<Stated>,
    /// Its streams, in the order they started or ended; a stream whose step
    /// never came is in none.
    pub starts: Vec<Start>,
    /// The recording's instant the leg's dialog ended at, or the run's end.
    pub ended_ms: u64,
}

/// A leg's endpoint while the run goes on.
struct Leg {
    plan: LegPlan,
    local: SocketAddr,
    player: Mutex<Option<Player>>,
    voice: Vec<i16>,
    state: Mutex<LegState>,
    stated_now: Notify,
}

#[derive(Default)]
struct LegState {
    stated: Vec<Stated>,
    met: BTreeSet<String>,
    answered: bool,
    ended_ms: Option<u64>,
    starts: Vec<Start>,
    /// The stream playing, and the instant its last packet is due.
    playing: Option<(usize, Instant)>,
}

impl Leg {
    fn state(&self) -> MutexGuard<'_, LegState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn player(&self) -> MutexGuard<'_, Option<Player>> {
        self.player.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Play `script` to `to` in place of what is left of the play before.
    fn play(&self, script: Script, to: SocketAddr) {
        if let Some(player) = self.player().as_ref() {
            drop(player.play(script, to));
        }
    }
}

struct Inner {
    clock: Clock,
    legs: BTreeMap<String, Arc<Leg>>,
}

impl Inner {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }
}

/// The endpoints of one cell's shape-mode media.
pub struct Director {
    inner: Arc<Inner>,
    /// The first port of the book past every pair the endpoints hold.
    next_port: u16,
}

impl Director {
    /// One endpoint per leg of `plans`, bound through `binder` on the IP
    /// `ip_of` names for the leg, at a pair from `rtp_base`; `clock` is the
    /// binder's recording clock. Refused where a leg names no endpoint IP;
    /// an environment failure where no pair binds.
    pub async fn bind(
        binder: &AgentBinder,
        plans: Vec<LegPlan>,
        ip_of: &BTreeMap<String, IpAddr>,
        rtp_base: u16,
        clock: Clock,
    ) -> Result<Director, Failure> {
        let mut legs = BTreeMap::new();
        let mut next_port = rtp_base;
        for (at, plan) in plans.into_iter().enumerate() {
            let ip = *ip_of.get(&plan.leg).ok_or_else(|| {
                Failure::Refused(format!("leg {} carries media on no bound endpoint", plan.leg))
            })?;
            let (player, local) = bound(binder, &plan, ip, next_port).await?;
            next_port = local.port().saturating_add(2);
            let leg = Leg {
                voice: reference_clip(VOICES[at % VOICES.len()]),
                plan,
                local,
                player: Mutex::new(Some(player)),
                state: Mutex::default(),
                stated_now: Notify::new(),
            };
            legs.insert(leg.plan.leg.clone(), Arc::new(leg));
        }
        Ok(Director { inner: Arc::new(Inner { clock, legs }), next_port })
    }

    /// The booking at `addr` with each leg's descriptions at its endpoint's
    /// IP and port, the book's other ports past them.
    pub fn booking(&self, addr: &str) -> Booking {
        let booking = Booking::new(addr, self.next_port);
        self.inner.legs.values().fold(booking, |booking, leg| {
            booking.with_leg(&leg.plan.leg, leg.local.ip().to_string(), leg.local.port())
        })
    }

    /// The tap the interpreter's recording tells.
    pub fn tap(&self) -> Arc<dyn LegTap> {
        Arc::new(Tap(self.inner.clone()))
    }

    /// Every leg's media ended now, its endpoint gone, and what each did.
    pub fn finish(self) -> Vec<LegRun> {
        let now = self.inner.now_ms();
        self.inner
            .legs
            .values()
            .map(|leg| {
                drop(leg.player().take());
                let mut state = leg.state();
                let ended_ms = *state.ended_ms.get_or_insert(now);
                LegRun {
                    plan: leg.plan.clone(),
                    local: leg.local,
                    stated: state.stated.clone(),
                    starts: state.starts.clone(),
                    ended_ms,
                }
            })
            .collect()
    }
}

/// A player for `plan` on `ip`, at the first pair from `from` that binds,
/// and its RTP address.
async fn bound(
    binder: &AgentBinder,
    plan: &LegPlan,
    ip: IpAddr,
    from: u16,
) -> Result<(Player, SocketAddr), Failure> {
    for pair in 0..PAIRS_TRIED {
        let Some(port) = from.checked_add(pair.saturating_mul(2)) else { break };
        let Some(above) = port.checked_add(1) else { break };
        let Ok(rtp) = binder.media_bind(SocketAddr::new(ip, port)).await else { continue };
        let Ok(rtcp) = binder.media_bind(SocketAddr::new(ip, above)).await else { continue };
        let local = SocketAddr::new(ip, port);
        let player = Player::with_rtcp(rtp, rtcp, config(plan, local))
            .map_err(|e| Failure::Environment(format!("leg {}'s player: {e}", plan.leg)))?;
        return Ok((player, local));
    }
    Err(Failure::Environment(format!(
        "leg {}: no RTP port pair from {from} binds on {ip} ({PAIRS_TRIED} tried)",
        plan.leg
    )))
}

/// The player of `plan` bound at `local`: the codec and packet time of its
/// first played stream, reports at the interval of the first that had RTCP.
fn config(plan: &LegPlan, local: SocketAddr) -> PlayerConfig {
    let mut config = PlayerConfig::for_address(local);
    config.stream.codec = plan.codec();
    config.stream.ptime_ms = plan.ptime_ms();
    let reported = plan.plays.iter().find_map(|played| played.stream.rtcp);
    match reported {
        Some(rtcp) => {
            let interval = rtcp.interval_us_p50.map_or(REPORT_INTERVAL, Duration::from_micros);
            config.with_reports(interval, format!("{}@{local}", plan.leg))
        }
        None => config,
    }
}

/// The recording's tap: each leg's media follows its leg's messages.
struct Tap(Arc<Inner>);

impl LegTap for Tap {
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]) {
        let Some(leg) = self.0.legs.get(leg) else { return };
        if ends_dialog(wire, leg.state().answered) {
            self.end(leg);
            return;
        }
        if answers_invite(wire) {
            leg.state().answered = true;
        }
        if dir == Dir::In {
            self.stated(leg, wire);
        }
    }

    fn step(&self, leg: &str, step: &str) {
        let Some(leg) = self.0.legs.get(leg) else { return };
        if !leg.state().met.insert(step.to_string()) {
            return;
        }
        let due: Vec<Played> =
            leg.plan.plays.iter().filter(|p| p.stream.start.step == step).cloned().collect();
        for played in due {
            let after = u64::try_from(played.stream.start.after_us).unwrap_or(0);
            let at = Instant::now() + Duration::from_micros(after);
            tokio::spawn(play_at(leg.clone(), played, at));
        }
    }
}

impl Tap {
    /// The system's description in `wire`, where it states an RTP address:
    /// the leg's media goes there from now.
    fn stated(&self, leg: &Leg, wire: &[u8]) {
        let Some(stream) = sniff::body(wire).and_then(first_audio_stream) else { return };
        let Some(rtp) = stream.rtp else { return };
        let mut state = leg.state();
        if state.stated.last().is_some_and(|s| s.rtp == rtp && s.rtcp == stream.rtcp) {
            return;
        }
        state.stated.push(Stated { rtp, rtcp: stream.rtcp, at_ms: self.0.now_ms() });
        let playing = state.playing.is_some() && state.ended_ms.is_none();
        drop(state);
        if playing {
            if let Some(player) = leg.player().as_ref() {
                player.retarget(rtp);
            }
        }
        leg.stated_now.notify_waiters();
    }

    /// The leg's dialog ended now: its media stops, and no stream starts.
    fn end(&self, leg: &Leg) {
        let mut state = leg.state();
        if state.ended_ms.is_some() {
            return;
        }
        state.ended_ms = Some(self.0.now_ms());
        let silenced = state.playing.take().is_some();
        let to = state.stated.last().map_or(leg.local, |s| s.rtp);
        drop(state);
        if silenced {
            leg.play(Script::new(), to);
        }
        leg.stated_now.notify_waiters();
    }
}

/// Whether `wire` is a 2xx to an INVITE.
fn answers_invite(wire: &[u8]) -> bool {
    sniff::resp_status(wire).is_some_and(|status| (200..300).contains(&status))
        && sniff::cseq_method_token(wire).as_deref() == Some("INVITE")
}

/// Whether `wire` ends its dialog's media: a BYE, a CANCEL, or a failure
/// final to an INVITE when no 2xx `answered` it.
fn ends_dialog(wire: &[u8], answered: bool) -> bool {
    if let Some(method) = sniff::req_method(wire) {
        return method == "BYE" || method == "CANCEL";
    }
    let failed = sniff::resp_status(wire).is_some_and(|status| status >= 300);
    failed && !answered && sniff::cseq_method_token(wire).as_deref() == Some("INVITE")
}

/// `played` on `leg` from `at`, once the system stated where the leg's
/// media goes.
async fn play_at(leg: Arc<Leg>, played: Played, at: Instant) {
    tokio::time::sleep_until(at).await;
    let mut waiting_since = None;
    let to = loop {
        let stated = leg.stated_now.notified();
        {
            let mut state = leg.state();
            if state.ended_ms.is_some() {
                state.starts.push(Start::Ended { index: played.index });
                return;
            }
            if let Some(far) = state.stated.last() {
                break far.rtp;
            }
        }
        waiting_since.get_or_insert_with(Instant::now);
        stated.await;
    };
    let now = Instant::now();
    let waited = waiting_since.map_or(Duration::ZERO, |since| now.duration_since(since));
    let waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
    let lasts = Duration::from_micros(played.stream.span_us)
        .saturating_add(Duration::from_millis(u64::from(played.ptime_ms)));
    let first = {
        let mut state = leg.state();
        let first = !state.starts.iter().any(|s| matches!(s, Start::Played { .. }));
        let replaced = state.playing.filter(|(_, until)| *until > now).map(|(index, _)| index);
        state.playing = Some((played.index, now + lasts));
        state.starts.push(Start::Played { index: played.index, waited_ms, replaced });
        first
    };
    let shape = script(&played.stream, played.ptime_ms, &leg.voice);
    let shape = if first {
        shape
    } else {
        shape.verbs().iter().cloned().fold(Script::new().then(Verb::Restart), Script::then)
    };
    leg.play(shape, to);
}
