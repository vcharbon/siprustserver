//! The endpoints of shape mode and what drives them. Before the run, one
//! player per socket of a leg, the leg's own first, bound through the cell's media plane
//! (`super::plane`) on the IP of the endpoint the leg's actor rides, at an RTP
//! port pair from the lane's book (a pair the host refuses passed over),
//! and the pairs of each further stream the leg's descriptions state held
//! after it, all the players of a cell counting from one instant: the booking writes that IP and those ports into the leg's
//! descriptions, and no port the director does not hold. During
//! the run, the recording's tap ([`LegTap`]) feeds each leg's
//! [`LegFold`], and the director does what the fold answers: it plays,
//! retargets and silences the leg's player, and wakes the fold when a
//! stream falls due.
//!
//! The endpoint sends RTCP reports as the first played stream that had RTCP
//! did, at most as many, never closer than RFC 3550 §6.2's 5 s, none once a
//! BYE ended its leg's dialog, and none while a refusal of the leg's initial
//! INVITE stands.
//! [`Director::finish`] ends every leg's media and hands back what was
//! played, the events each endpoint heard, and what it taped where it
//! taped, each read while the director still holds its player; the players go with
//! it, sending nothing more, no RTCP BYE among it.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use media_harness::player::{Began, HeardEvent, Player, PlayerConfig, Script, Sent, Tape, Verb};
use pivot_interpreter::{Booking, Carrier, DescribesLegs, Dir, LegTap};
use pivot_schema::media::Continues;
use scenario_harness::Describes;
use sip_clock::Clock;
use sip_message::sdp_stream::first_audio_stream;
use sip_net::UdpEndpoint;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::bind::{bound, config, reserved, Bound};
use super::book::{Book, Found};
use super::fold::{Act, LegFold, Shut, Start, Stated};
use super::path::{self, Crossing, LegPath, Rebound};
use super::plan::{LegPlan, Played};
use super::plane::MediaPlane;
use super::script::script;
use super::secure::{KeyFault, LegSrtp, Plain, Secured, SrtpFigures};
use super::sockets::{Begun, SocketRun};
use super::voice::{self, Voice};
use crate::Failure;

/// The microseconds of one tick of the 8 kHz media clock.
const US_PER_TICK: i64 = 125;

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
    /// The recording's instant of the leg's first datagram; `None` where none
    /// crossed it.
    pub first_ms: Option<u64>,
    /// The recording's instant the leg's dialog ended at, or the run's end.
    pub ended_ms: u64,
    /// The G.711 packets its endpoint heard, where the director taped them;
    /// empty otherwise.
    pub tape: Tape,
    /// The telephone events its endpoint's listener heard, in the order
    /// first heard; the figures hold each to the events sent and keep no
    /// code (`events::heard_events`).
    pub heard_events: Vec<HeardEvent>,
    /// The sockets its party holds beside `local`.
    pub further: Vec<SocketRun>,
    /// Each time the system's description alone kept its endpoint from
    /// sending ([`LegFold::shut`]).
    pub shut: Vec<Shut>,
    /// Each time its party refused, against its case, the stream it was to
    /// send ([`LegFold::declines`]), and why.
    pub declines: Vec<Shut>,
    pub declined: Vec<KeyFault>,
    /// Where each stream that played began, by index.
    pub begun: BTreeMap<usize, Begun>,
    /// The public addresses its path moved `local` to.
    pub rebound: Vec<Rebound>,
    /// What its SRTP did; `None` where its media is RTP.
    pub srtp: Option<SrtpFigures>,
}

/// One socket of a leg's endpoint and the player on it.
struct Socket {
    /// `None` for the leg's own.
    name: Option<String>,
    stranger: bool,
    local: SocketAddr,
    /// The public addresses its path's rebinds move it to, in order.
    then: Vec<SocketAddr>,
    player: Option<Player>,
}

/// A leg's endpoint while the run goes on.
struct Leg {
    /// Its place in the document's order.
    at: usize,
    /// The leg's own first.
    sockets: Mutex<Vec<Socket>>,
    local: SocketAddr,
    /// The IP address its descriptions state.
    stated_ip: IpAddr,
    crossing: Arc<Crossing>,
    /// The RTP port of each further stream the leg's descriptions state, by
    /// its index among them.
    streams: Vec<(usize, u16)>,
    /// The sockets holding those ports, never read, gone with the leg.
    _spares: Vec<Box<dyn UdpEndpoint>>,
    voice: Voice,
    /// `None` where its party's media is RTP.
    srtp: Option<Arc<Secured>>,
    /// What it describes where its media is RTP.
    plain: Plain,
    fold: Mutex<LegFold>,
    book: Mutex<Book>,
    /// The recording's instant each play started at, by stream.
    begun_ms: Mutex<BTreeMap<usize, u64>>,
    /// Each play started, by stream: what it sent once it is over.
    plays: Mutex<Vec<(usize, JoinHandle<Sent>)>>,
}

impl Socket {
    fn of(name: Option<String>, stranger: bool, bound: Bound) -> Self {
        let Bound { player, local, then, .. } = bound;
        Self { name, stranger, local, then, player: Some(player) }
    }

    /// Its player gone, and what it heard, its tape where `taping`, having
    /// moved over `crossing`.
    fn taken(&mut self, taping: bool, crossing: &Crossing) -> SocketRun {
        let player = self.player.take();
        let heard = player.as_ref();
        SocketRun {
            name: self.name.clone().unwrap_or_default(),
            stranger: self.stranger,
            local: self.local,
            tape: heard.filter(|_| taping).map(Player::take_tape).unwrap_or_default(),
            heard_events: heard.map(Player::heard_events).unwrap_or_default(),
            rebound: crossing.moved(&self.then),
        }
    }
}

impl Leg {
    fn fold(&self) -> MutexGuard<'_, LegFold> {
        self.fold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sockets(&self) -> MutexGuard<'_, Vec<Socket>> {
        self.sockets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the fold answered, done on the leg's players; each play's source
    /// told back to the fold. Once a BYE crossed the leg, they send
    /// nothing more, RTP or RTCP (RFC 3261 §15.1.1, §15.1.2), and still
    /// listen; while a refusal of the initial INVITE stands, they send
    /// nothing either.
    fn act(&self, fold: &mut LegFold, acts: Vec<Act>, now_ms: u64) {
        let sockets = self.sockets();
        let players = || sockets.iter().filter_map(|s| Some((s, s.player.as_ref()?)));
        for act in acts {
            match act {
                Act::Play { index, to, restart } => {
                    self.play(fold, &sockets, (index, to, restart), now_ms);
                }
                Act::Quiet { socket, to } => players()
                    .filter(|(on, _)| on.name == socket)
                    .for_each(|(_, player)| drop(player.play(Script::new(), to))),
                Act::Retarget(to) => players().for_each(|(_, player)| player.retarget(to)),
                Act::Silence(to) => {
                    players().for_each(|(_, player)| drop(player.play(Script::new(), to)));
                }
                Act::Release => players().for_each(|(_, player)| player.release()),
                Act::Withhold(withheld) => players()
                    .filter(|(on, _)| !on.stranger)
                    .for_each(|(_, player)| player.withhold(withheld)),
            }
        }
        if fold.ended_ms().is_some() {
            players().for_each(|(_, player)| player.end());
        }
    }

    /// Stream `index` played to `to` from its socket, under a new numbering
    /// where `restart`, or on in the one it continues.
    fn play(
        &self,
        fold: &mut LegFold,
        sockets: &[Socket],
        (index, to, restart): (usize, SocketAddr, bool),
        now_ms: u64,
    ) {
        let Some(played) = fold.plan().plays.iter().find(|p| p.index == index) else { return };
        let of = |s: &Socket| s.name.as_deref() == played.socket();
        let Some(at) = sockets.iter().position(of) else { return };
        let Some(player) = sockets.get(at).and_then(|socket| socket.player.as_ref()) else {
            return;
        };
        let said = voice::says(self.at, fold.plan(), played);
        let shape = script(&played.stream, played.ptime_ms, &said);
        let opening = self.opening(sockets, at, played, restart);
        let whole = shape.verbs().iter().cloned().fold(opening, Script::then);
        let play = if played.stream.play.is_some() {
            player.play_on(whole, to)
        } else {
            player.play(whole, to)
        };
        fold.played(index, player.ssrc());
        self.begun_ms.lock().unwrap_or_else(PoisonError::into_inner).insert(index, now_ms);
        self.plays.lock().unwrap_or_else(PoisonError::into_inner).push((index, play));
    }

    /// The numbering and the marker `played` opens with, on the socket `at`
    /// of `sockets`.
    fn opening(&self, sockets: &[Socket], at: usize, played: &Played, restart: bool) -> Script {
        let ssrc = played.stream.ssrc;
        let numbering = |at: usize| {
            sockets.get(at).and_then(|socket| socket.player.as_ref()).map(Player::numbering)
        };
        let play = played.stream.play.clone().unwrap_or_default();
        let mut book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        let mut opening = Script::new();
        if let Some(Continues { timestamp_leap_us, sequence_leap }) = play.continues {
            let found = match book.find(ssrc, at) {
                Found::Here => None,
                Found::At(other) => numbering(other),
                Found::Left(numbering) => Some(numbering),
                Found::Nowhere => None,
            };
            opening = found.into_iter().map(Verb::Number).fold(opening, Script::then);
            let ticks = timestamp_leap_us / US_PER_TICK;
            opening = opening.then(Verb::Leap { ticks, numbers: sequence_leap });
        } else if restart {
            opening = opening.then(Verb::Restart);
        }
        if let Some(now) = numbering(at) {
            book.turn(at, ssrc, now);
        }
        play.marker.into_iter().map(Verb::Marker).fold(opening, Script::then)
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
    /// One endpoint per leg of `plans`, bound through `plane` on the IP
    /// `ip_of` names for the leg, or for the leg its translator lends it the
    /// address of, at a pair from `rtp_base`, and one per
    /// further socket of the leg at a pair after it; the pairs above
    /// it its first stream states beyond one, and the pairs of each further
    /// stream, as `booked` states them for the leg (the port-pair count of
    /// each, `pivot_interpreter::booked_streams`), held unread;
    /// `clock` is the plane's recording clock; each endpoint tapes what it
    /// hears where `taping`. Refused where a leg names no endpoint IP; an
    /// environment failure where no pair binds, or where the first stream's
    /// further pairs do not bind right above its first.
    pub async fn bind(
        plane: &dyn MediaPlane,
        plans: Vec<LegPlan>,
        ip_of: &BTreeMap<String, IpAddr>,
        rtp_base: u16,
        booked: &BTreeMap<String, Vec<u16>>,
        clock: Clock,
        taping: bool,
    ) -> Result<Director, Failure> {
        let mut legs = BTreeMap::new();
        let mut next_port = rtp_base;
        let origin = Some(Instant::now());
        for (at, plan) in plans.into_iter().enumerate() {
            let crossing = Arc::new(Crossing::new(&plan.path));
            let direct = Crossing::new(&LegPath::default());
            let public_of = plan.path.public_of().unwrap_or(&plan.leg);
            let ip = *ip_of.get(public_of).ok_or_else(|| {
                Failure::Refused(format!("leg {} carries media on no bound endpoint", plan.leg))
            })?;
            let secured = |srtp: &LegSrtp| Secured::new(&plan.leg, srtp.clone(), clock.clone());
            let srtp = plan.srtp.as_ref().map(secured);
            let configured = |local| PlayerConfig { origin, ..config(&plan, None, local, taping) };
            let from = (ip, next_port);
            let own =
                bound(plane, &plan, (None, &crossing), from, srtp.as_ref(), configured).await?;
            let local = own.local;
            next_port = own.next_port;
            let further = booked.get(&plan.leg).map(Vec::as_slice).unwrap_or_default();
            let mut streams = Vec::new();
            let mut spares = Vec::new();
            if let Some(&first) = further.first().filter(|pairs| **pairs > 1) {
                let (held, port) = reserved(plane, &plan.leg, ip, next_port, first - 1).await?;
                if port != next_port {
                    return Err(Failure::Environment(format!(
                        "leg {}: the {first} port pairs of its first stream from {} do not bind on {ip}",
                        plan.leg,
                        local.port()
                    )));
                }
                next_port = port.saturating_add((first - 1).saturating_mul(2));
                spares.extend(held);
            }
            for (index, pairs) in further.iter().copied().enumerate().skip(1) {
                let (held, port) = reserved(plane, &plan.leg, ip, next_port, pairs).await?;
                next_port = port.saturating_add(pairs.max(1).saturating_mul(2));
                streams.push((index, port));
                spares.extend(held);
            }
            let mut sockets = vec![Socket::of(None, false, own)];
            for socket in &plan.sockets {
                let name = Some(socket.name.as_str());
                let configured =
                    |local| PlayerConfig { origin, ..config(&plan, name, local, taping) };
                let crossed = if socket.stranger { &direct } else { &*crossing };
                let own = srtp.as_ref().filter(|_| !socket.stranger);
                let from = (ip, next_port);
                let further = bound(plane, &plan, (name, crossed), from, own, configured).await?;
                next_port = further.next_port;
                sockets.push(Socket::of(Some(socket.name.clone()), socket.stranger, further));
            }
            let name = plan.leg.clone();
            let (_, voice) = voice::of_leg(at);
            let leg = Leg {
                at,
                voice,
                srtp,
                plain: Plain::default(),
                local,
                stated_ip: plan.path.private().unwrap_or(ip),
                crossing,
                sockets: Mutex::new(sockets),
                book: Mutex::default(),
                begun_ms: Mutex::default(),
                streams,
                _spares: spares,
                fold: Mutex::new(LegFold::new(plan)),
                plays: Mutex::default(),
            };
            legs.insert(name, Arc::new(leg));
        }
        Ok(Director { inner: Arc::new(Inner { clock, legs, taping }), next_port })
    }

    /// The booking at `addr` with each leg's descriptions at its endpoint's
    /// IP, or the private one its translator hides, its first stream at its endpoint's port and each further one at
    /// the port held for it, under the profile and with the keys of its
    /// media; it hands out no port the director does not hold.
    pub fn booking(&self, addr: &str) -> Booking {
        let booking = Booking::new(addr, self.next_port);
        let booking = self.inner.legs.iter().fold(booking, |booking, (name, leg)| {
            let booking = booking.with_leg(name, leg.stated_ip.to_string(), leg.local.port());
            let booking = leg
                .streams
                .iter()
                .fold(booking, |booking, (index, port)| booking.with_stream(name, *index, *port));
            let sockets = leg.sockets();
            let parties = sockets.iter().filter(|socket| !socket.stranger);
            parties.fold(booking, |booking, socket| match &socket.name {
                Some(named) => booking.with_socket(name, named, socket.local.port()),
                None => booking,
            })
        });
        booking.holding_only().described_by(self.inner.clone())
    }

    /// The descriptions each leg sends as they are stored, none of their lines
    /// written by the lane: where one refuses its stream, its case does.
    pub fn sent_as_stored(&self, stored: &BTreeMap<String, Vec<Vec<u8>>>) {
        for (leg, description) in
            stored.iter().flat_map(|(leg, all)| all.iter().map(move |d| (leg, d)))
        {
            let leg = self.inner.legs.get(leg).filter(|_| refuses(description));
            if let Some(leg) = leg {
                leg.fold().refused_by_case(description);
            }
        }
    }

    /// Where the endpoint of `leg` sends and takes its media.
    pub fn local(&self, leg: &str) -> Option<SocketAddr> {
        self.inner.legs.get(leg).map(|leg| leg.local)
    }

    /// What writes the profile and the keys of `leg`'s media into the
    /// descriptions its party sends; `None` where its media is RTP.
    pub fn describes(&self, leg: &str) -> Option<Arc<dyn Describes>> {
        let secured = self.inner.legs.get(leg)?.srtp.clone()?;
        Some(secured)
    }

    /// Where the endpoint of `leg` sends and takes media on its socket `name`.
    pub fn socket(&self, leg: &str, name: &str) -> Option<SocketAddr> {
        let sockets = self.inner.legs.get(leg)?.sockets();
        sockets.iter().find(|s| s.name.as_deref() == Some(name)).map(|s| s.local)
    }

    /// The tap the interpreter's recording tells.
    pub fn tap(&self) -> Arc<dyn LegTap> {
        Arc::new(Tap(self.inner.clone()))
    }

    /// Every leg's media ended now, its endpoint gone, and what each did,
    /// each play's withheld packets counted and its first packet known once
    /// it is over, what it taped and the events it heard taken as it went.
    pub async fn finish(self) -> Vec<LegRun> {
        let now = self.inner.now_ms();
        let mut runs = Vec::new();
        for leg in self.inner.legs.values() {
            let mut runs_on = leg
                .sockets()
                .iter_mut()
                .map(|s| s.taken(self.inner.taping, &leg.crossing))
                .collect::<Vec<_>>();
            let own = (!runs_on.is_empty()).then(|| runs_on.remove(0));
            let (tape, heard_events, rebound) =
                own.map(|own| (own.tape, own.heard_events, own.rebound)).unwrap_or_default();
            let plays =
                std::mem::take(&mut *leg.plays.lock().unwrap_or_else(PoisonError::into_inner));
            let begun_ms =
                std::mem::take(&mut *leg.begun_ms.lock().unwrap_or_else(PoisonError::into_inner));
            let mut sent: BTreeMap<usize, Sent> = BTreeMap::new();
            for (index, play) in plays {
                sent.insert(index, play.await.unwrap_or_default());
            }
            let first = |index: &usize| sent.get(index).and_then(|sent| sent.began);
            let begun = begun_ms
                .iter()
                .filter_map(|(index, at_ms)| {
                    let Began { seq, timestamp, after, .. } = first(index)?;
                    let after_ms = u64::try_from(after.as_millis()).unwrap_or(u64::MAX);
                    let at_ms = at_ms.saturating_add(after_ms);
                    Some((*index, Begun { at_ms, seq: seq.get(), timestamp: timestamp.get() }))
                })
                .collect();
            let mut fold = leg.fold();
            let ended_ms = fold.finish(now);
            let mut starts = fold.starts().to_vec();
            for start in &mut starts {
                if let Start::Played { index, withheld, ssrc, .. } = start {
                    *withheld = sent.get(index).map_or(0, |sent| sent.withheld);
                    *ssrc = first(index).map(|first| first.ssrc.get()).or(*ssrc);
                }
            }
            runs.push(LegRun {
                plan: fold.plan().clone(),
                voice: leg.voice,
                local: leg.local,
                stated: fold.stated().to_vec(),
                starts,
                shut: fold.shut().to_vec(),
                declines: fold.declines().to_vec(),
                declined: fold.declined().to_vec(),
                first_ms: fold.first_ms(),
                ended_ms,
                tape,
                heard_events,
                further: runs_on,
                rebound,
                begun,
                srtp: leg.srtp.as_ref().map(|srtp| srtp.figures()),
            });
        }
        runs
    }
}

/// Whether `description` refuses its first audio stream.
fn refuses(description: &[u8]) -> bool {
    first_audio_stream(description).is_some_and(|stream| stream.refused)
}

/// What a cell's legs state of their media's profile and keys.
impl DescribesLegs for Inner {
    fn described(&self, leg: &str, carrier: Carrier<'_>, sdp: String) -> String {
        let Some(leg) = self.legs.get(leg) else { return sdp };
        let described = match &leg.srtp {
            Some(srtp) => srtp.described(carrier, &sdp),
            None => leg.plain.described(carrier, &sdp),
        };
        if refuses(sdp.as_bytes()) {
            leg.fold().refused_by_case(described.as_bytes());
        }
        described
    }
}

/// The recording's tap: each leg's fold follows its leg's messages.
struct Tap(Arc<Inner>);

impl LegTap for Tap {
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]) {
        let Some(leg) = self.0.legs.get(leg) else { return };
        match &leg.srtp {
            Some(srtp) => srtp.crosses(dir, wire),
            None => leg.plain.crosses(dir, wire),
        }
        let mut fold = leg.fold();
        let now_ms = self.0.now_ms();
        let acts = fold.datagram(dir, wire, now_ms);
        leg.act(&mut fold, acts, now_ms);
    }

    /// Every leg is told of every step: an authored stream may start from
    /// a step of any.
    fn step(&self, _leg: &str, step: &str) {
        let now_ms = self.0.now_ms();
        for leg in self.0.legs.values() {
            let inner = self.0.clone();
            path::fall(&leg.crossing, step, move || inner.now_ms());
            let due = leg.fold().step(step, now_ms);
            for (index, due_ms) in due {
                tokio::spawn(fall_due(self.0.clone(), leg.clone(), index, due_ms));
            }
        }
    }
}

/// Stream `index` of `leg` falls due at the recording's instant `due_ms`.
async fn fall_due(inner: Arc<Inner>, leg: Arc<Leg>, index: usize, due_ms: u64) {
    let wait = due_ms.saturating_sub(inner.now_ms());
    tokio::time::sleep(Duration::from_millis(wait)).await;
    let mut fold = leg.fold();
    let now_ms = inner.now_ms();
    let acts = fold.due(index, due_ms, now_ms);
    leg.act(&mut fold, acts, now_ms);
}

#[cfg(test)]
#[path = "director_tests.rs"]
mod tests;
