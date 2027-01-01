//! What one leg's endpoint does, folded over what its recording tells:
//! each datagram that crosses the leg, each step it meets, each stream
//! falling due, each at its instant in milliseconds of the recording's
//! clock. The fold decides and the director acts: it answers what to play,
//! where to, and what to silence. Pure.
//!
//! - The system's description on the leg (the first audio stream of one
//!   it sent there, in any framing) is where the leg's media goes from then on.
//! - A stream is due `start.after_us` after its `start.step` met its
//!   datagram, the first time it did; a stream due while the system has
//!   stated no address on the leg yet waits for one, and the wait is noted.
//! - A later stream replaces what is left of the one before, under a new
//!   SSRC (RFC 3550 §8), whichever of the leg's sockets each leaves from; one
//!   that plays beside the others (§12.2) replaces only its own socket's.
//! - A stranger's stream is no party's: it goes to the address the system
//!   stated whatever the leg negotiated.
//! - The endpoint obeys what the leg negotiated (RFC 3264 §5.1, §6.1): a
//!   stream whose payload type the leg's latest descriptions, its own and
//!   the system's, do not both list is not played; while either
//!   description closes the endpoint's sending direction (its own not
//!   sending, the system's not receiving or at no address, §8.4), every
//!   packet due is withheld, from its own offer on until an answer opens it.
//!   A stream the endpoint refuses against its case is owed all the same
//!   (`declined`).
//! - The leg's media ends at its dialog's end ([`Dialog`]): a BYE either
//!   way, or a failure final to its initial INVITE that no new initial
//!   INVITE follows. While such a refusal stands, the leg plays nothing and
//!   a stream falling due waits; a new initial INVITE lifts it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_interpreter::Dir;
use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::{sniff, SdpDirection};

use super::declined::{Declined, Own};
use super::dialog::{Change, Dialog};
pub use super::outcome::{Act, Start, Stated};
use super::plan::{LegPlan, Played};
use super::secure::{negotiates, KeyFault};

/// The words of a stream's reason for not playing where its leg did not
/// negotiate its payload type.
pub(crate) const NOT_NEGOTIATED: &str = "was not negotiated";

/// From when the endpoint's sending was closed, and until when where it opened
/// again.
pub type Shut = (u64, Option<u64>);

/// One leg's endpoint as its recording drives it.
#[derive(Debug, Clone)]
pub struct LegFold {
    plan: LegPlan,
    stated: Vec<Stated>,
    met: BTreeSet<String>,
    /// The instant of the first datagram that crossed the leg.
    first_ms: Option<u64>,
    dialog: Dialog,
    ended_ms: Option<u64>,
    /// The instant of the refusal standing on the initial INVITE.
    refused_ms: Option<u64>,
    /// Whether a refusal let go of the far party: the first address the
    /// system states once it is lifted names it again.
    released: bool,
    /// The streams whose step was met and that have not fallen due yet, and
    /// the instant each falls due.
    scheduled: BTreeMap<usize, u64>,
    /// The streams waiting for an address, or for a refusal to be lifted,
    /// and the instant each fell due.
    waiting: BTreeMap<usize, u64>,
    starts: Vec<Start>,
    /// The stream each socket plays (`None` the leg's own), and the instant
    /// its last packet is due.
    playing: BTreeMap<Option<String>, (usize, u64)>,
    /// The latest description the endpoint sent on the leg, and the latest
    /// the system did.
    local: Option<Own>,
    remote: Option<StatedStream>,
    /// Whether the leg's descriptions let the endpoint send.
    sending: bool,
    /// Each time the system's description alone kept the endpoint from
    /// sending, the last going on where it has no end.
    shut: Vec<Shut>,
    /// Each time the endpoint refused, against its case, the stream it was to
    /// send.
    declines: Vec<Shut>,
    declined: Declined,
    /// The offer a request on the leg made, not answered with a final yet.
    offer: Option<Offer>,
    /// The offer an INVITE without one leaves to its answer.
    late: Late,
}

/// The offer of an INVITE that makes none (RFC 3261 §13.2.1): made by a
/// response, and answered by the ACK or by a PRACK (RFC 3262 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Late {
    /// The leg's latest INVITE leaves none, or the one left was answered.
    No,
    /// No response made it yet.
    Due,
    /// A response made it, and nothing answered it yet.
    Made,
}

/// An offer a request made (RFC 3264 §4): the way it crossed, the
/// request's CSeq and the leg's descriptions from before it, which its
/// refusal restores (RFC 3261 §14.1); a retransmission of the request
/// keeps them.
#[derive(Debug, Clone)]
struct Offer {
    dir: Dir,
    cseq: Option<u32>,
    method: Option<String>,
    local: Option<Own>,
    remote: Option<StatedStream>,
    /// Whether a description answered it, early in its call (RFC 6337 §2.1)
    /// or in its final.
    answered: bool,
}

impl Offer {
    /// Whether `wire`, crossing the leg in `dir`, is this offer's request
    /// again: a retransmission.
    fn repeated_by(&self, dir: Dir, wire: &[u8]) -> bool {
        self.dir == dir
            && self.cseq == sniff::cseq_number(wire)
            && self.method == sniff::cseq_method_token(wire)
    }
}

impl LegFold {
    /// The fold of `plan`'s leg before its first datagram.
    pub fn new(plan: LegPlan) -> Self {
        let declined = Declined::new(plan.srtp.is_some());
        Self {
            plan,
            stated: Vec::new(),
            met: BTreeSet::new(),
            first_ms: None,
            dialog: Dialog::default(),
            ended_ms: None,
            refused_ms: None,
            released: false,
            scheduled: BTreeMap::new(),
            waiting: BTreeMap::new(),
            starts: Vec::new(),
            playing: BTreeMap::new(),
            local: None,
            remote: None,
            sending: true,
            shut: Vec::new(),
            declines: Vec::new(),
            declined,
            offer: None,
            late: Late::No,
        }
    }

    pub fn plan(&self) -> &LegPlan {
        &self.plan
    }

    /// Each address the system stated on the leg, in order.
    pub fn stated(&self) -> &[Stated] {
        &self.stated
    }

    /// Its streams, in the order they started or ended.
    pub fn starts(&self) -> &[Start] {
        &self.starts
    }

    /// Each time the system's description alone kept the endpoint from
    /// sending.
    pub fn shut(&self) -> &[Shut] {
        &self.shut
    }

    /// Each time the endpoint refused, against its case, the stream it was to
    /// send.
    pub fn declines(&self) -> &[Shut] {
        &self.declines
    }

    /// Why it did.
    pub fn declined(&self) -> &[KeyFault] {
        self.declined.faults()
    }

    /// The case itself refuses the stream in `description`, which the endpoint
    /// is to send.
    pub fn refused_by_case(&mut self, description: &[u8]) {
        self.declined.is_of_case(description);
    }

    /// The instant of the first datagram that crossed the leg, `None` before.
    pub fn first_ms(&self) -> Option<u64> {
        self.first_ms
    }

    /// The instant the leg's dialog ended at, `None` while it goes on.
    pub fn ended_ms(&self) -> Option<u64> {
        self.ended_ms
    }

    /// `wire` crossed the leg in `dir` at `now_ms`.
    pub fn datagram(&mut self, dir: Dir, wire: &[u8], now_ms: u64) -> Vec<Act> {
        self.first_ms.get_or_insert(now_ms);
        if self.ended_ms.is_some() {
            return Vec::new();
        }
        let mut acts = match self.dialog.on(wire) {
            Change::Ended => return self.end(now_ms),
            Change::Refused => {
                self.refused_ms = Some(now_ms);
                self.release()
            }
            Change::Asked => {
                self.refused_ms = None;
                Vec::new()
            }
            Change::None => Vec::new(),
        };
        if !negotiates(wire) {
            return acts;
        }
        self.answered(wire, now_ms, &mut acts);
        if dir == Dir::In {
            self.declined.heard(wire);
        }
        let stated = sniff::session_description(wire).and_then(first_audio_stream);
        let answers = self.answers_late(wire, stated.is_some());
        if let Some(stream) = stated {
            let repeated = self.offer.as_ref().is_some_and(|offer| offer.repeated_by(dir, wire));
            if sniff::req_method(wire).is_some() && !repeated && !answers {
                self.offer = Some(Offer {
                    dir,
                    cseq: sniff::cseq_number(wire),
                    method: sniff::cseq_method_token(wire),
                    local: self.local.clone(),
                    remote: self.remote.clone(),
                    answered: false,
                });
            } else if let Some(offer) = self.offer.as_mut().filter(|offer| offer.dir != dir) {
                offer.answered = true;
            }
            match dir {
                Dir::In => {
                    acts.extend(self.on_stated(&stream, now_ms));
                    self.remote = Some(stream);
                }
                Dir::Out => self.local = Some(self.declined.said(wire, stream)),
            }
        }
        self.redirect(now_ms, &mut acts);
        if self.refused_ms.is_none() {
            acts.extend(self.start_waiting(now_ms));
        }
        acts
    }

    /// Whether `wire`, with a description or not (`states`), is the request
    /// that answers a late offer, which it then settles.
    fn answers_late(&mut self, wire: &[u8], states: bool) -> bool {
        let method = sniff::cseq_method_token(wire);
        let answers = match (sniff::req_method(wire).is_some(), method.as_deref()) {
            (true, Some("INVITE")) => {
                self.late = if states { Late::No } else { Late::Due };
                false
            }
            (true, Some("ACK")) => true,
            (true, Some("PRACK")) => states && self.late == Late::Made,
            (false, Some("INVITE")) if states && self.late == Late::Due => {
                self.late = Late::Made;
                false
            }
            _ => false,
        };
        if answers {
            self.late = Late::No;
        }
        answers
    }

    /// The step `step` met its datagram at `now_ms`: the streams it starts,
    /// each with the instant it falls due, the first time it is met.
    pub fn step(&mut self, step: &str, now_ms: u64) -> Vec<(usize, u64)> {
        if !self.met.insert(step.to_string()) {
            return Vec::new();
        }
        let due: Vec<(usize, u64)> = self
            .plan
            .plays
            .iter()
            .filter(|p| p.stream.start.step == step)
            .map(|p| (p.index, now_ms.saturating_add(after_ms(p))))
            .collect();
        if self.ended_ms.is_some() {
            self.starts.extend(due.iter().map(|&(index, _)| Start::Ended { index }));
            return Vec::new();
        }
        self.scheduled.extend(due.iter().copied());
        due
    }

    /// Stream `index`, due at `due_ms`, fell due at `now_ms`.
    pub fn due(&mut self, index: usize, due_ms: u64, now_ms: u64) -> Vec<Act> {
        if self.scheduled.remove(&index).is_none() {
            return Vec::new();
        }
        if let Some(ended_ms) = self.ended_ms {
            self.starts.push(unplayed(index, due_ms, ended_ms));
            return Vec::new();
        }
        match self.target() {
            Some(to) if self.refused_ms.is_none() => {
                self.start(Due { index, due_ms, waited_ms: 0 }, to, now_ms)
            }
            Some(_) | None => {
                self.waiting.insert(index, due_ms);
                Vec::new()
            }
        }
    }

    /// Where the leg's media goes: the RTP address of the system's
    /// description in force, where it states one.
    fn target(&self) -> Option<SocketAddr> {
        self.remote.as_ref().and_then(|remote| remote.rtp)
    }

    /// Each waiting stream started at `now_ms`, where the system's
    /// description in force states an address.
    fn start_waiting(&mut self, now_ms: u64) -> Vec<Act> {
        let Some(to) = self.target() else { return Vec::new() };
        let waiting = std::mem::take(&mut self.waiting);
        waiting
            .into_iter()
            .flat_map(|(index, due_ms)| {
                let waited_ms = now_ms.saturating_sub(due_ms);
                self.start(Due { index, due_ms, waited_ms }, to, now_ms)
            })
            .collect()
    }

    /// The play going on silenced.
    fn silence(&mut self) -> Vec<Act> {
        if std::mem::take(&mut self.playing).is_empty() {
            return Vec::new();
        }
        self.stated.last().map(|far| Act::Silence(far.rtp)).into_iter().collect()
    }

    /// A refusal of the initial INVITE ended the session its early answer
    /// started: the play going on ends and the far party, which the first
    /// play named, is let go.
    fn release(&mut self) -> Vec<Act> {
        self.playing.clear();
        if !self.starts.iter().any(|s| matches!(s, Start::Played { .. })) {
            return Vec::new();
        }
        self.released = true;
        vec![Act::Release]
    }

    /// A final response in `wire` to the pending offer's request settles
    /// it: a refusal puts the leg's descriptions back as they were before
    /// it, the system's address with them.
    fn answered(&mut self, wire: &[u8], now_ms: u64, acts: &mut Vec<Act>) {
        let Some(status) = sniff::resp_status(wire).filter(|status| *status >= 200) else { return };
        let Some(offer) = self.offer.take_if(|offer| {
            offer.cseq == sniff::cseq_number(wire) && offer.method == sniff::cseq_method_token(wire)
        }) else {
            return;
        };
        if status < 300 {
            return;
        }
        self.local = offer.local;
        self.remote = offer.remote;
        if let Some(remote) = self.remote.clone() {
            acts.extend(self.on_stated(&remote, now_ms));
        }
    }

    /// The direction the leg's descriptions now state, the player told
    /// where it changed.
    fn redirect(&mut self, now_ms: u64, acts: &mut Vec<Act>) {
        let shut = self.shut_by_system();
        follow(&mut self.shut, shut, now_ms);
        let declines = self.local.as_ref().is_some_and(|own| own.declined);
        follow(&mut self.declines, declines, now_ms);
        let sending = self.direction_open();
        if sending != self.sending {
            self.sending = sending;
            acts.push(Act::Withhold(!sending));
        }
    }

    /// Whether the leg's latest descriptions let the endpoint send: its own
    /// sends, and the system's receives at an address. An endpoint that
    /// received an offer and sent no answer yet does not send (RFC 3264
    /// §6).
    fn direction_open(&self) -> bool {
        self.party_sends() && self.system_receives()
    }

    /// Whether the system's description alone closes the direction. Not
    /// while an offer is unanswered: the two in force then answer different
    /// ones.
    fn shut_by_system(&self) -> bool {
        let settled = self.offer.as_ref().is_none_or(|offer| offer.answered);
        settled && self.late != Late::Made && self.party_sends() && !self.system_receives()
    }

    /// Whether the endpoint's own description lets it send: it did not refuse
    /// the stream (RFC 3264 §6), and states that it sends.
    fn party_sends(&self) -> bool {
        let sends = |Own { stream: s, .. }: &Own| {
            !s.refused && matches!(s.direction, SdpDirection::SendRecv | SdpDirection::SendOnly)
        };
        self.local.as_ref().map_or(self.remote.is_none(), sends)
    }

    fn system_receives(&self) -> bool {
        self.remote.as_ref().is_none_or(|s| {
            s.rtp.is_some()
                && matches!(s.direction, SdpDirection::SendRecv | SdpDirection::RecvOnly)
        })
    }

    /// Whether the leg's latest descriptions, the system's and, where it
    /// sent one, the endpoint's, both list payload type `pt`.
    fn negotiates(&self, pt: u8) -> bool {
        let lists = |s: &StatedStream| s.payload_types.contains(&pt);
        self.remote.as_ref().is_some_and(lists)
            && self.local.as_ref().is_none_or(|own| lists(&own.stream))
    }

    /// The system's description `stream`, where it states an RTP address:
    /// the leg's media goes there from now, its RTCP on the RTP address when
    /// it states `a=rtcp-mux` (RFC 5761); the far party a lifted refusal let
    /// go is named again, at that address.
    fn on_stated(&mut self, stream: &StatedStream, now_ms: u64) -> Vec<Act> {
        let Some(rtp) = stream.rtp else { return Vec::new() };
        let rtcp = if stream.rtcp_mux { Some(rtp) } else { stream.rtcp };
        let renamed = self.released && self.refused_ms.is_none();
        self.released &= !renamed;
        if !self.stated.last().is_some_and(|s| s.rtp == rtp && s.rtcp == rtcp) {
            self.stated.push(Stated { rtp, rtcp, at_ms: now_ms });
        } else if !renamed {
            return Vec::new();
        }
        if !self.playing.is_empty() || renamed {
            vec![Act::Retarget(rtp)]
        } else {
            Vec::new()
        }
    }

    /// The stream `due` names plays to `to` from `now_ms`.
    fn start(&mut self, due: Due, to: SocketAddr, now_ms: u64) -> Vec<Act> {
        let Due { index, due_ms, waited_ms } = due;
        let Some(played) = self.plan.plays.iter().find(|p| p.index == index) else {
            return Vec::new();
        };
        let socket = played.socket().map(str::to_string);
        let stranger = self.plan.is_stranger(socket.as_deref());
        let beside = self.plan.is_beside(played);
        let lasts_ms = played.lasts_ms();
        let pt = played.codec.payload_number();
        if !stranger && !self.negotiates(pt) {
            let why = format!(
                "its payload type {pt} {NOT_NEGOTIATED}: the leg's offer and answer do not both \
                 list it (RFC 3264 §5.1)"
            );
            self.starts.push(Start::Unplayed { index, due_ms: Some(due_ms), why });
            return Vec::new();
        }
        let first = !self.has_played_on(socket.as_deref());
        let before: Vec<(Option<String>, (usize, u64))> = self
            .playing
            .iter()
            .filter(|(on, _)| **on == socket || !(beside || self.plays_apart(on)))
            .map(|(on, playing)| (on.clone(), *playing))
            .collect();
        let replaced = before.iter().find(|(_, (_, until))| *until > now_ms).map(|(_, p)| p.0);
        let mut acts = Vec::new();
        for (on, _) in before {
            self.playing.remove(&on);
            if on != socket {
                acts.push(Act::Quiet { socket: on, to });
            }
        }
        self.playing.insert(socket, (index, now_ms.saturating_add(lasts_ms)));
        self.starts.push(Start::Played {
            index,
            due_ms,
            waited_ms,
            replaced,
            ssrc: None,
            withheld: 0,
        });
        acts.push(Act::Play { index, to, restart: !first });
        acts
    }

    /// Whether a stream played on the leg's socket `on`.
    fn has_played_on(&self, on: Option<&str>) -> bool {
        self.starts.iter().any(|start| {
            let Start::Played { index, .. } = start else { return false };
            self.plan.plays.iter().any(|p| p.index == *index && p.socket() == on)
        })
    }

    /// Whether socket `on` plays a stranger's stream, which none replaces.
    fn plays_apart(&self, on: &Option<String>) -> bool {
        self.plan.is_stranger(on.as_deref())
    }

    /// The leg's dialog ended at `now_ms`: its media stops, and no stream
    /// starts.
    fn end(&mut self, now_ms: u64) -> Vec<Act> {
        if self.ended_ms.is_some() {
            return Vec::new();
        }
        self.ended_ms = Some(now_ms);
        self.close_waiting(now_ms);
        self.silence()
    }

    /// Each stream waiting at `ended_ms`, when the leg's media ended: owed
    /// from its due instant, or ended before it was due.
    fn close_waiting(&mut self, ended_ms: u64) {
        for (index, due_ms) in std::mem::take(&mut self.waiting) {
            self.starts.push(unplayed(index, due_ms, ended_ms));
        }
    }

    /// Stream `index`'s play, the latest, carries the source `ssrc`.
    pub fn played(&mut self, index: usize, ssrc: u32) {
        let latest = self.starts.iter_mut().rev().find_map(|start| match start {
            Start::Played { index: played, ssrc, .. } if *played == index => Some(ssrc),
            _ => None,
        });
        if let Some(latest) = latest {
            *latest = Some(ssrc);
        }
    }

    /// The leg at the run's end, `now_ms`: the instant its media ended, a
    /// refusal standing on its initial INVITE its end. Every stream it was
    /// to play has its outcome: one whose step was never met is unplayed.
    pub fn finish(&mut self, now_ms: u64) -> u64 {
        let ended_ms = *self.ended_ms.get_or_insert(self.refused_ms.unwrap_or(now_ms));
        self.waiting.append(&mut self.scheduled);
        self.close_waiting(ended_ms);
        for played in &self.plan.plays {
            let decided = self.starts.iter().any(|start| start.index() == played.index);
            if !decided && !self.met.contains(&played.stream.start.step) {
                let why = format!("its start step `{}` was never met", played.stream.start.step);
                self.starts.push(Start::Unplayed { index: played.index, due_ms: None, why });
            }
        }
        ended_ms
    }
}

/// `closed` from `now_ms` on, or not, as the last of `spans` ends with.
fn follow(spans: &mut Vec<Shut>, closed: bool, now_ms: u64) {
    match spans.last_mut() {
        Some((_, until @ None)) if !closed => *until = Some(now_ms),
        Some((_, None)) => {}
        _ if closed => spans.push((now_ms, None)),
        _ => {}
    }
}

/// A stream falling due: its index, its due instant, and how long it
/// waited past it for an address.
#[derive(Debug, Clone, Copy)]
struct Due {
    index: usize,
    due_ms: u64,
    waited_ms: u64,
}

/// The outcome of stream `index`, due at `due_ms`, never played before its
/// leg's media ended at `ended_ms`.
fn unplayed(index: usize, due_ms: u64, ended_ms: u64) -> Start {
    if due_ms > ended_ms {
        Start::Ended { index }
    } else {
        Start::Waited { index, due_ms }
    }
}

/// How long after its step `played` falls due, in milliseconds; a start
/// before the step falls due at it.
fn after_ms(played: &Played) -> u64 {
    u64::try_from(played.stream.start.after_us).unwrap_or(0) / 1000
}

#[cfg(test)]
#[path = "fold_tests.rs"]
pub(crate) mod tests;
