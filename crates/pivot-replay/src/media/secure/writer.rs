//! The descriptions of a secured party: its keys drawn and stated. A key
//! belongs to the text it is stated in: the text in force states it again,
//! and another is another draw, but where it answers the same offer from the
//! same address (RFC 3261 §13.2.1). A key that served and is not in force is
//! never stated: its draw is not taken again (RFC 3711 §9.1).

use std::net::SocketAddr;

use sip_message::sdp_doc::{parse_sdp_body, MediaLine};
use sip_message::sdp_stream::first_audio_stream;
use srtp::{sdes, MasterKey, Suite};

use super::contexts::Contexts;
use super::description::{covered, secured, Cover};
use super::dialogs::{InForce, Session};
use super::draw::{drawn, is_same};
use super::taken::{first_taken, Line};
use super::LegSrtp;

/// A description written: its text before its keys, and the draw they are of.
pub(super) struct Written {
    pub(super) text: String,
    pub(super) draw: u64,
    answers: Answers,
}

/// What a description answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answers {
    Nothing,
    /// The offer of the request at this place.
    Offer(u64),
    /// An offer that did not cross the leg.
    Unknown,
}

/// Where the party takes its audio, by its description `own`.
fn rtp_of(own: &str) -> Option<SocketAddr> {
    first_audio_stream(own.as_bytes())?.rtp
}

/// The place of the audio stream keys are followed for among `own`'s.
fn audio_of(own: &str) -> usize {
    first_audio_stream(own.as_bytes()).map_or(0, |stream| stream.media_line)
}

/// What the leg holds as a description is written.
pub(super) struct Held<'h> {
    /// The session it is written in, `None` before its first answer.
    pub(super) session: Option<&'h Session>,
    /// The party's keys in force on any dialog, as stated.
    pub(super) in_force: Vec<&'h str>,
    /// The contexts of the keys that served.
    pub(super) contexts: &'h Contexts,
}

impl<'h> Held<'h> {
    fn session_in_force(&self) -> Option<&'h InForce> {
        self.session?.in_force()
    }
}

/// An offer the party answers.
#[derive(Clone, Copy)]
pub(super) struct Offer<'o> {
    /// The place of its request, `None` where none of the leg's made it.
    pub(super) of: Option<u64>,
    pub(super) text: &'o [u8],
    /// Whether the system takes its audio elsewhere in it than it did.
    pub(super) moved: bool,
}

/// What a party of a leg stated so far.
pub(super) struct Writer {
    leg: String,
    srtp: LegSrtp,
    /// The draws made so far; none is made twice.
    draws: u64,
    /// The media lines of the longest description written.
    streams: usize,
    written: Vec<Written>,
}

impl Writer {
    pub(super) fn new(leg: &str, srtp: LegSrtp) -> Self {
        Self { leg: leg.to_string(), srtp, draws: 0, streams: 0, written: Vec::new() }
    }

    pub(super) fn suites(&self) -> &[Suite] {
        &self.srtp.suites
    }

    /// `own` as an offer: a line per suite, in order, tagged from 1 (RFC 4568
    /// §5.1.1).
    pub(super) fn offer(&mut self, own: &str, held: &Held<'_>) -> String {
        let latest = self.written.last();
        let again = latest.filter(|last| last.answers == Answers::Nothing && last.text == own);
        let in_force = held.session_in_force().filter(|held| held.text == own);
        let drawn = [in_force.map(|held| held.draw), again.map(|last| last.draw)];
        let mut drawn = drawn.into_iter().flatten();
        let draw = drawn.find(|draw| self.may_state(own, &self.srtp.suites, *draw, held));
        let draw = self.write(own, Answers::Nothing, draw);
        covered(own, |index, transport| {
            let stated = |(at, suite): (usize, &Suite)| {
                format!("a=crypto:{} {} {}", at + 1, suite.name(), self.key(*suite, draw, index))
            };
            let transport = secured(transport)?.to_string();
            let cryptos = self.srtp.suites.iter().enumerate().map(stated).collect();
            Some(Cover { transport, cryptos, refused: false })
        })
    }

    /// `own` as the answer to `offer`: under each offered profile, the first
    /// offered line the party takes, its tag kept (RFC 4568 §5.1.2); a stream
    /// offered without SRTP, or with no line it takes, refused. Where the
    /// session is past that offer, it states the key in force.
    pub(super) fn answer(&mut self, own: &str, offer: Offer<'_>, held: &Held<'_>) -> String {
        let offered = parse_sdp_body(offer.text).map(|doc| doc.media).unwrap_or_default();
        let audio = audio_of(own);
        let taken = offered.get(audio).and_then(|offered| self.takes(offered));
        let suites: Vec<Suite> = taken.map(|(_, suite)| suite).into_iter().collect();
        let in_force = held.session_in_force();
        let again = self.answered_again(own, offer, &suites, held);
        let is_past = offer.of.zip(held.session).is_some_and(|(of, held)| held.is_past(of));
        if let Some(in_force) = in_force.filter(|_| again.is_none() && is_past) {
            return self.restated(own, in_force);
        }
        let same = in_force.filter(|held| !offer.moved && held.text == own).map(|held| held.draw);
        let same = same.filter(|draw| self.may_state(own, &suites, *draw, held));
        let answers = offer.of.map_or(Answers::Unknown, Answers::Offer);
        let draw = self.write(own, answers, again.or(same));
        covered(own, |index, transport| {
            secured(transport)?;
            let Some(offered) = offered.get(index) else {
                return Some(refused(transport));
            };
            Some(self.taken(offered, draw, index).unwrap_or_else(|| refused(&offered.transport)))
        })
    }

    /// `own`, its audio under the key `in_force`, which is settled: its peer
    /// ignores it (RFC 3261 §13.2.1).
    pub(super) fn restated(&self, own: &str, in_force: &InForce) -> String {
        let (audio, line, suite) = (audio_of(own), &in_force.own, in_force.suite);
        covered(own, |index, transport| {
            let transport = secured(transport)?.to_string();
            let key = match index == audio {
                true => line.params.clone(),
                false => self.key(suite, in_force.draw, index),
            };
            let crypto = format!("a=crypto:{} {} {key}", line.tag, suite.name());
            Some(Cover { transport, cryptos: vec![crypto], refused: false })
        })
    }

    /// The draw of the party's earlier answer to `offer` from where `own`
    /// takes its audio, its key in force on the dialog that answer is of.
    fn answered_again(
        &self,
        own: &str,
        offer: Offer<'_>,
        suites: &[Suite],
        held: &Held<'_>,
    ) -> Option<u64> {
        let answers = Answers::Offer(offer.of?);
        let is_it =
            |written: &&Written| written.answers == answers && rtp_of(&written.text) == rtp_of(own);
        let mut drawn = self.written.iter().rev().filter(is_it).map(|written| written.draw);
        drawn.find(|draw| self.states_no_key_but(own, suites, *draw, &held.in_force, held))
    }

    /// Whether `own` may state the keys of `suites` of `draw` in its session.
    fn may_state(&self, own: &str, suites: &[Suite], draw: u64, held: &Held<'_>) -> bool {
        let in_force = held.session_in_force().map(|held| held.own.params.as_str());
        let in_force: Vec<&str> = in_force.into_iter().collect();
        self.states_no_key_but(own, suites, draw, &in_force, held)
    }

    /// Whether each key of `suites` that `own` states of `draw` is one of
    /// `in_force`, or never served.
    fn states_no_key_but(
        &self,
        own: &str,
        suites: &[Suite],
        draw: u64,
        in_force: &[&str],
        held: &Held<'_>,
    ) -> bool {
        let audio = audio_of(own);
        suites.iter().all(|suite| {
            let key = drawn(*suite, &self.from(draw, audio));
            in_force.contains(&sdes::write(&key).as_str()) || !held.contexts.sent_under(&key)
        })
    }

    /// The line of `offered` the party takes, where it is one of SRTP.
    fn takes(&self, offered: &MediaLine) -> Option<(String, Suite)> {
        let lines = Line::of(offered);
        let (line, suite) = first_taken(&lines, &self.srtp.suites, |key| self.drew(key))?;
        Some((line.tag.clone(), suite))
    }

    fn taken(&self, offered: &MediaLine, draw: u64, index: usize) -> Option<Cover> {
        let transport = secured(&offered.transport)?;
        if !transport.eq_ignore_ascii_case(&offered.transport) {
            return None;
        }
        let (tag, suite) = self.takes(offered)?;
        let crypto = format!("a=crypto:{tag} {} {}", suite.name(), self.key(suite, draw, index));
        Some(Cover { transport: transport.to_string(), cryptos: vec![crypto], refused: false })
    }

    /// `own` is written with the keys of `draw`, or of a new one.
    fn write(&mut self, own: &str, answers: Answers, draw: Option<u64>) -> u64 {
        let draw = draw.unwrap_or_else(|| {
            self.draws += 1;
            self.draws
        });
        let streams = parse_sdp_body(own.as_bytes()).map_or(0, |doc| doc.media.len());
        self.streams = self.streams.max(streams);
        self.written.push(Written { text: own.to_string(), draw, answers });
        draw
    }

    /// The latest description written that states the key of `line` for its
    /// audio.
    pub(super) fn stating(&self, line: &Line, suite: Suite) -> Option<&Written> {
        let is_it = |written: &&Written| {
            self.key(suite, written.draw, audio_of(&written.text)) == line.params
        };
        self.written.iter().rev().find(is_it)
    }

    /// Whether `key` is one the party drew, whatever the lifetime and the MKI
    /// stated with it: a key belongs to one direction (RFC 4568 §7.1.1).
    pub(super) fn drew(&self, key: &MasterKey) -> bool {
        let is_it = |draw, stream| is_same(drawn(key.suite(), &self.from(draw, stream)), key);
        (1..=self.draws).any(|draw| (0..self.streams).any(|stream| is_it(draw, stream)))
    }

    fn key(&self, suite: Suite, draw: u64, stream: usize) -> String {
        sdes::write(&drawn(suite, &self.from(draw, stream))).as_str().to_string()
    }

    /// What the key of the media line `stream` of the draw `draw` is drawn
    /// from.
    fn from(&self, draw: u64, stream: usize) -> String {
        format!("{}/{}/{draw}/{stream}", self.srtp.nonce, self.leg)
    }
}

fn refused(transport: &str) -> Cover {
    Cover { transport: transport.to_string(), cryptos: Vec::new(), refused: true }
}
