//! The descriptions of a secured party: its keys drawn and stated. A key
//! belongs to the text it is stated in: the same text again states it
//! again, and another is another draw.

use sip_message::sdp_doc::{parse_sdp_body, MediaLine};
use srtp::Suite;

use super::description::{covered, secured, Cover};
use super::draw::drawn;
use super::taken::{first_taken, Line};
use super::LegSrtp;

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
    last: Option<Written>,
    /// What an offer not answered yet replaced, restored where it is refused.
    before: Option<Written>,
}

impl Writer {
    pub(super) fn new(leg: &str, srtp: LegSrtp) -> Self {
        Self { leg: leg.to_string(), srtp, draws: 0, last: None, before: None }
    }

    pub(super) fn suites(&self) -> &[Suite] {
        &self.srtp.suites
    }

    /// `own` as an offer: a line per suite, in order, tagged from 1 (RFC 4568
    /// §5.1.1).
    pub(super) fn offer(&mut self, own: &str) -> String {
        let before = self.last.clone();
        let draw = self.draw_of(own, false);
        if before.as_ref().is_some_and(|before| before.draw != draw) {
            self.before = before;
        }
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
        self.before = None;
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
        let (line, suite) = first_taken(&lines, &self.srtp.suites)?;
        let key = self.key(suite, draw, index);
        let crypto = format!("a=crypto:{} {} {key}", line.tag, suite.name());
        Some(Cover { transport: transport.to_string(), cryptos: vec![crypto], refused: false })
    }

    /// The party's last offer was refused: its description before is the one
    /// in force again.
    pub(super) fn refused(&mut self) {
        if let Some(before) = self.before.take() {
            self.last = Some(before);
        }
    }

    /// The party's last offer was answered.
    pub(super) fn answered(&mut self) {
        self.before = None;
    }

    /// The draw of the keys of `own`: that of its last description where the
    /// text is the same and no `new` one is called for.
    fn draw_of(&mut self, own: &str, new: bool) -> u64 {
        if let Some(last) = self.last.as_ref().filter(|last| !new && last.text == own) {
            return last.draw;
        }
        self.draws += 1;
        self.last = Some(Written { text: own.to_string(), draw: self.draws });
        self.draws
    }

    fn key(&self, suite: Suite, draw: u64, stream: usize) -> String {
        let from = format!("{}/{}/{draw}/{stream}", self.srtp.nonce, self.leg);
        drawn(suite, &from).as_str().to_string()
    }
}

fn refused(transport: &str) -> Cover {
    Cover { transport: transport.to_string(), cryptos: Vec::new(), refused: true }
}
