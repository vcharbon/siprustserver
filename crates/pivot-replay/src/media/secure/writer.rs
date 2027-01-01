//! The descriptions of a secured party: its keys drawn and stated. A key
//! belongs to the text it is stated in: the same text again states it
//! again, and another is another draw.

use std::num::NonZeroU16;

use sip_message::sdp_doc::{parse_sdp_body, MediaLine};
use srtp::{sdes, MasterKey, Protector, Suite};

use super::description::{covered, secured, Cover};
use super::draw::drawn;
use super::taken::{first_taken, Line};
use super::LegSrtp;

/// The sources of a context made to compare its key: it protects nothing.
const NO_SOURCE: NonZeroU16 = NonZeroU16::MIN;

/// A description written, and the draw its keys are of.
#[derive(Clone)]
struct Written {
    text: String,
    draw: u64,
}

/// What a party of a leg stated so far.
pub(super) struct Writer {
    leg: String,
    srtp: LegSrtp,
    /// The draws made so far; none is made twice.
    draws: u64,
    /// The media lines of the longest description written.
    streams: usize,
    last: Option<Written>,
    /// What the exchange going on replaced, restored where its offer is
    /// refused.
    before: Option<Written>,
}

impl Writer {
    pub(super) fn new(leg: &str, srtp: LegSrtp) -> Self {
        Self { leg: leg.to_string(), srtp, draws: 0, streams: 0, last: None, before: None }
    }

    pub(super) fn suites(&self) -> &[Suite] {
        &self.srtp.suites
    }

    /// `own` as an offer: a line per suite, in order, tagged from 1 (RFC 4568
    /// §5.1.1).
    pub(super) fn offer(&mut self, own: &str) -> String {
        let draw = self.draw_of(own, false);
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
    /// system `moved`, a key is drawn whatever the text.
    pub(super) fn answer(&mut self, own: &str, offer: &[u8], moved: bool) -> String {
        let draw = self.draw_of(own, moved);
        let offered = parse_sdp_body(offer).map(|doc| doc.media).unwrap_or_default();
        covered(own, |index, transport| {
            secured(transport)?;
            let Some(offered) = offered.get(index) else {
                return Some(refused(transport));
            };
            Some(self.taken(offered, draw, index).unwrap_or_else(|| refused(&offered.transport)))
        })
    }

    fn taken(&self, offered: &MediaLine, draw: u64, index: usize) -> Option<Cover> {
        let transport = secured(&offered.transport)?;
        if !transport.eq_ignore_ascii_case(&offered.transport) {
            return None;
        }
        let lines = Line::of(offered);
        let (line, suite) = first_taken(&lines, &self.srtp.suites, |key| self.drew(key))?;
        let key = self.key(suite, draw, index);
        let crypto = format!("a=crypto:{} {} {key}", line.tag, suite.name());
        Some(Cover { transport: transport.to_string(), cryptos: vec![crypto], refused: false })
    }

    /// The latest offer, of either side, was refused: the party's description
    /// before the exchange is the one in force again.
    pub(super) fn refused(&mut self) {
        if let Some(before) = self.before.take() {
            self.last = Some(before);
        }
    }

    /// The latest offer, of either side, was accepted.
    pub(super) fn accepted(&mut self) {
        self.before = None;
    }

    /// The draw of the keys of `own`: that of its last description where the
    /// text is the same and no `new` one is called for.
    fn draw_of(&mut self, own: &str, new: bool) -> u64 {
        if let Some(last) = self.last.as_ref().filter(|last| !new && last.text == own) {
            return last.draw;
        }
        self.draws += 1;
        let streams = parse_sdp_body(own.as_bytes()).map_or(0, |doc| doc.media.len());
        self.streams = self.streams.max(streams);
        self.before = self.last.replace(Written { text: own.to_string(), draw: self.draws });
        self.draws
    }

    /// Whether `key` is one the party drew, whatever the lifetime and the MKI
    /// stated with it: a key belongs to one direction (RFC 4568 §7.1.1).
    pub(super) fn drew(&self, key: &MasterKey) -> bool {
        let is_it = |draw, stream| {
            let own = drawn(key.suite(), &self.from(draw, stream));
            Protector::new(own, NO_SOURCE).holds(key)
        };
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
