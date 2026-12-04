//! The endpoints of shape mode and what drives them. Before the run, one
//! player per leg that carries media, bound through the binder's outside
//! media view on the IP of the endpoint the leg's actor rides, at an RTP
//! port pair from the lane's book (a pair the host refuses passed over):
//! the booking writes that IP and port into the leg's descriptions. During
//! the run, the recording's tap ([`LegTap`]) feeds each leg's
//! [`LegFold`], and the director does what the fold answers: it plays,
//! retargets and silences the leg's player, and wakes the fold when a
//! stream falls due.
//!
//! The endpoint sends RTCP reports as the first played stream that had RTCP
//! did, at most as many, never closer than RFC 3550 §6.2's 5 s.
//! [`Director::finish`] ends every leg's media and hands back what was
//! played, the events each endpoint heard (held to what the scripts played,
//! no code heard kept), and what it taped where it
//! taped, each read while the director still holds its player; the players go with
//! it, sending nothing more, no RTCP BYE among it.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use media_harness::player::{Player, PlayerConfig, Script, Sent, Tape, Verb};
use pivot_interpreter::{Booking, Dir, LegTap};
use scenario_harness::AgentBinder;
use sip_clock::Clock;
use tokio::task::JoinHandle;

use super::events::{self, HeardEventFigures};
use super::fold::{Act, LegFold, Start, Stated};
use super::plan::LegPlan;
use super::script::{script, EVENT_PAYLOAD_TYPE};
use super::voice::{self, Voice};
use crate::Failure;

/// How many port pairs past the book's next one a leg's endpoint tries
/// before the cell is refused.
const PAIRS_TRIED: u16 = 64;

/// The shortest report interval (RFC 3550 §6.2).
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// What one leg's endpoint did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegRun {
    pub plan: LegPlan,
    /// Where the audio its endpoint said came from.
    pub voice: Voice,
    /// Where the endpoint sent and took the leg's media.
    pub local: SocketAddr,
    /// Each address the system stated on the leg, in order.
    pub stated: Vec<Stated>,
    /// Each stream's outcome, in the order they started or ended; a stream
    /// whose step never came is last, not played for that reason.
    pub starts: Vec<Start>,
    /// The recording's instant the leg's dialog ended at, or the run's end.
    pub ended_ms: u64,
    /// The G.711 packets its endpoint heard, where the director taped them;
    /// empty otherwise.
    pub tape: Tape,
    /// The telephone events its endpoint's listener heard, in the order
    /// first heard, each held to what the scripts played
    /// ([`events::heard_events`]).
    pub heard_events: Vec<HeardEventFigures>,
}

/// A leg's endpoint while the run goes on.
struct Leg {
    local: SocketAddr,
    player: Mutex<Option<Player>>,
    said: Vec<i16>,
    voice: Voice,
    fold: Mutex<LegFold>,
    /// Each play started, by stream: what it sent once it is over.
    plays: Mutex<Vec<(usize, JoinHandle<Sent>)>>,
}

impl Leg {
    fn fold(&self) -> MutexGuard<'_, LegFold> {
        self.fold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn player(&self) -> MutexGuard<'_, Option<Player>> {
        self.player.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the fold answered, done on the leg's player; each play's source
    /// told back to the fold.
    fn act(&self, fold: &mut LegFold, acts: Vec<Act>) {
        let player = self.player();
        let Some(player) = player.as_ref() else { return };
        for act in acts {
            match act {
                Act::Play { index, to, restart } => {
                    let Some(played) = fold.plan().plays.iter().find(|p| p.index == index) else {
                        continue;
                    };
                    let shape = script(&played.stream, played.ptime_ms, &self.said);
                    let shape = if restart {
                        shape
                            .verbs()
                            .iter()
                            .cloned()
                            .fold(Script::new().then(Verb::Restart), Script::then)
                    } else {
                        shape
                    };
                    let play = player.play(shape, to);
                    fold.played(index, player.ssrc());
                    self.plays.lock().unwrap_or_else(PoisonError::into_inner).push((index, play));
                }
                Act::Retarget(to) => player.retarget(to),
                Act::Silence(to) => drop(player.play(Script::new(), to)),
                Act::Withhold(withheld) => player.withhold(withheld),
            }
        }
    }
}

struct Inner {
    clock: Clock,
    legs: BTreeMap<String, Arc<Leg>>,
    /// Whether each leg's endpoint tapes what it hears.
    taping: bool,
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
    /// binder's recording clock; each endpoint tapes what it hears where
    /// `taping`. Refused where a leg names no endpoint IP; an environment
    /// failure where no pair binds.
    pub async fn bind(
        binder: &AgentBinder,
        plans: Vec<LegPlan>,
        ip_of: &BTreeMap<String, IpAddr>,
        rtp_base: u16,
        clock: Clock,
        taping: bool,
    ) -> Result<Director, Failure> {
        let mut legs = BTreeMap::new();
        let mut next_port = rtp_base;
        for (at, plan) in plans.into_iter().enumerate() {
            let ip = *ip_of.get(&plan.leg).ok_or_else(|| {
                Failure::Refused(format!("leg {} carries media on no bound endpoint", plan.leg))
            })?;
            let (player, local) = bound(binder, &plan, ip, next_port, taping).await?;
            next_port = local.port().saturating_add(2);
            let name = plan.leg.clone();
            let (said, voice) = voice::of_leg(at);
            let leg = Leg {
                said,
                voice,
                local,
                player: Mutex::new(Some(player)),
                fold: Mutex::new(LegFold::new(plan)),
                plays: Mutex::default(),
            };
            legs.insert(name, Arc::new(leg));
        }
        Ok(Director { inner: Arc::new(Inner { clock, legs, taping }), next_port })
    }

    /// The booking at `addr` with each leg's descriptions at its endpoint's
    /// IP and port, the book's other ports past them.
    pub fn booking(&self, addr: &str) -> Booking {
        let booking = Booking::new(addr, self.next_port);
        self.inner.legs.iter().fold(booking, |booking, (name, leg)| {
            booking.with_leg(name, leg.local.ip().to_string(), leg.local.port())
        })
    }

    /// The tap the interpreter's recording tells.
    pub fn tap(&self) -> Arc<dyn LegTap> {
        Arc::new(Tap(self.inner.clone()))
    }

    /// Every leg's media ended now, its endpoint gone, and what each did,
    /// each play's withheld packets counted once it is over, what it taped
    /// and the events it heard taken as it went, held to the digits every
    /// leg's scripts played.
    pub async fn finish(self) -> Vec<LegRun> {
        let now = self.inner.now_ms();
        let outcomes: Vec<_> = self
            .inner
            .legs
            .values()
            .map(|leg| {
                let fold = leg.fold();
                (fold.plan().clone(), fold.starts().to_vec())
            })
            .collect();
        let played =
            events::played_digits(outcomes.iter().map(|(plan, starts)| (plan, starts.as_slice())));
        let mut runs = Vec::new();
        for leg in self.inner.legs.values() {
            let player = leg.player().take();
            let tape = match &player {
                Some(player) if self.inner.taping => player.take_tape(),
                Some(_) | None => Tape::default(),
            };
            let heard = player.as_ref().map(Player::heard_events).unwrap_or_default();
            let heard_events = events::heard_events(heard, &played);
            drop(player);
            let plays =
                std::mem::take(&mut *leg.plays.lock().unwrap_or_else(PoisonError::into_inner));
            let mut withheld: BTreeMap<usize, u64> = BTreeMap::new();
            for (index, play) in plays {
                let sent = play.await.unwrap_or_default();
                let counted = withheld.entry(index).or_default();
                *counted = counted.saturating_add(sent.withheld);
            }
            let mut fold = leg.fold();
            let ended_ms = fold.finish(now);
            let mut starts = fold.starts().to_vec();
            for start in &mut starts {
                if let Start::Played { index, withheld: counted, .. } = start {
                    *counted = withheld.get(index).copied().unwrap_or(0);
                }
            }
            runs.push(LegRun {
                plan: fold.plan().clone(),
                voice: leg.voice,
                local: leg.local,
                stated: fold.stated().to_vec(),
                starts,
                ended_ms,
                tape,
                heard_events,
            });
        }
        runs
    }
}

/// A player for `plan` on `ip`, at the first pair from `from` that binds,
/// and its RTP address.
async fn bound(
    binder: &AgentBinder,
    plan: &LegPlan,
    ip: IpAddr,
    from: u16,
    taping: bool,
) -> Result<(Player, SocketAddr), Failure> {
    for pair in 0..PAIRS_TRIED {
        let Some(port) = from.checked_add(pair.saturating_mul(2)) else { break };
        let Some(above) = port.checked_add(1) else { break };
        let Ok(rtp) = binder.media_bind(SocketAddr::new(ip, port)).await else { continue };
        let Ok(rtcp) = binder.media_bind(SocketAddr::new(ip, above)).await else { continue };
        let local = SocketAddr::new(ip, port);
        let player = Player::with_rtcp(rtp, rtcp, config(plan, local, taping))
            .map_err(|e| Failure::Environment(format!("leg {}'s player: {e}", plan.leg)))?;
        return Ok((player, local));
    }
    Err(Failure::Environment(format!(
        "leg {}: no RTP port pair from {from} binds on {ip} ({PAIRS_TRIED} tried)",
        plan.leg
    )))
}

/// The player of `plan` bound at `local`: the codec and packet time of its
/// first played stream; where a played stream had RTCP, the first such
/// one's reports, as many as its capture shows at most (none where it
/// shows none), each its span over that count apart and never under
/// [`MIN_REPORT_INTERVAL`]; its listener taping what it hears where
/// `taping`.
fn config(plan: &LegPlan, local: SocketAddr, taping: bool) -> PlayerConfig {
    let mut config = PlayerConfig::for_address(local);
    config.listen.tape = taping;
    config.stream.codec = plan.codec();
    config.stream.ptime_ms = plan.ptime_ms();
    config.stream.event_payload_number = EVENT_PAYLOAD_TYPE;
    let reported =
        plan.plays.iter().find_map(|played| played.stream.rtcp.map(|rtcp| (played, rtcp)));
    match reported {
        Some((played, rtcp)) if rtcp.packets > 0 => {
            let count = rtcp.packets;
            let interval =
                Duration::from_micros(played.stream.span_us / count).max(MIN_REPORT_INTERVAL);
            config.with_reports(interval, format!("{}@{local}", plan.leg)).with_report_limit(count)
        }
        Some(_) | None => config,
    }
}

/// The recording's tap: each leg's fold follows its leg's messages.
struct Tap(Arc<Inner>);

impl LegTap for Tap {
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]) {
        let Some(leg) = self.0.legs.get(leg) else { return };
        let mut fold = leg.fold();
        let acts = fold.datagram(dir, wire, self.0.now_ms());
        leg.act(&mut fold, acts);
    }

    fn step(&self, leg: &str, step: &str) {
        let Some(leg) = self.0.legs.get(leg) else { return };
        let due = leg.fold().step(step, self.0.now_ms());
        for (index, due_ms) in due {
            tokio::spawn(fall_due(self.0.clone(), leg.clone(), index, due_ms));
        }
    }
}

/// Stream `index` of `leg` falls due at the recording's instant `due_ms`.
async fn fall_due(inner: Arc<Inner>, leg: Arc<Leg>, index: usize, due_ms: u64) {
    let wait = due_ms.saturating_sub(inner.now_ms());
    tokio::time::sleep(Duration::from_millis(wait)).await;
    let mut fold = leg.fold();
    let acts = fold.due(index, due_ms, inner.now_ms());
    leg.act(&mut fold, acts);
}

#[cfg(test)]
#[path = "director_tests.rs"]
mod tests;
