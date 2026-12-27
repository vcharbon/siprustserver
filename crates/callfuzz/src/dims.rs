//! The dimensions of a draw, one [`Row`] each: its word (the knob a lane
//! reads it from, the stream it draws from), its default rate, what the call
//! must be for it to be drawn ([`Needs`]), whether it claims the call's one
//! act after the end, and its draw, once per call or once per party.
//!
//! Each dimension draws from its own stream, forked off the call's by its
//! word ([`Rng::fork`]), so a rate changed on one leaves every other's draws
//! as they were wherever the two do not meet on the call.

use scenario_harness::actor::answers::Reply;
use scenario_harness::actor::{ActorCall, ActorSpec};

use crate::{FuzzConfig, Rng};

mod drawn;

pub use drawn::drawn_in;

/// One dimension of the draw, in the order the draw takes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dim {
    Cancel,
    Reattempt,
    Jitter,
    Payload,
    Info,
    Decor,
    Nat,
    Contact,
    Tel,
    Video,
    Codecs,
    BareFinal,
    OriginBreak,
    Offer,
    AckHold,
    Answers,
    PrackHold,
    Stray,
    StrayLate,
    Copy,
    Source,
    Leap,
    Silence,
    Marker,
    Digits,
    Loss,
    Outage,
    Late,
    Twice,
    Stranger,
    EarlyTalk,
    Move,
    Refer,
    LostMessage,
}

impl Dim {
    pub const COUNT: usize = 34;

    /// The knob that states the dimension's rate under `prefix`: the word
    /// upper-cased, `-` read as `_` (`CALLFUZZ_` and `bare-final` name
    /// `CALLFUZZ_BARE_FINAL`).
    pub fn knob(self, prefix: &str, suffix: &str) -> String {
        format!("{prefix}{}{suffix}", self.row().word.to_ascii_uppercase().replace('-', "_"))
    }

    /// The dimension's row.
    pub fn row(self) -> &'static Row {
        &TABLE[self as usize]
    }
}

/// What a call must be for a dimension to be drawn on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needs(u8);

impl Needs {
    pub const NONE: Needs = Needs(0);
    /// No party withholds its ACK or PRACK: the call's dialogs carry more
    /// than the far end's give-up.
    pub const LIVE_DIALOG: Needs = Needs(1);
    /// The network neither loses, delays nor echoes: the act goes at a time
    /// a recovery would move.
    pub const CLEAN_NET: Needs = Needs(2);
    /// The caller sends no CANCEL, which mostly confirms no dialog.
    pub const NO_CANCEL: Needs = Needs(4);
    /// The call has a party beside its caller.
    pub const TWO_PARTIES: Needs = Needs(8);
    /// Every party answers the PRACKs it takes: one left unanswered keeps its
    /// sender awaiting a final past the caller's BYE.
    pub const PRACKS_ANSWERED: Needs = Needs(16);

    pub const fn and(self, other: Needs) -> Needs {
        Needs(self.0 | other.0)
    }

    fn within(self, met: Needs) -> bool {
        self.0 & !met.0 == 0
    }
}

/// How a dimension draws: once on the call, or once on each party, on its
/// network, or on what its parties say, which the lane that plays their audio
/// draws and which changes no message, but for the re-offer of [`Dim::Move`]
/// and the REFER of [`Dim::Refer`].
#[derive(Clone, Copy)]
pub enum Draw {
    Call(fn(&mut Rng, &mut ActorCall, &FuzzConfig, &mut Vec<String>)),
    Party(fn(&mut Rng, &mut ActorSpec, &FuzzConfig, &mut Vec<String>)),
    Audio,
    /// What the network does to the call's messages, drawn before the call is
    /// built ([`crate::lost_message`]) by the lane that carries them.
    Network,
}

/// One dimension: its word, default rate in percent, needs, claim and draw.
pub struct Row {
    pub dim: Dim,
    pub word: &'static str,
    pub default_pct: u64,
    pub needs: Needs,
    /// The dimension's act goes once the call ended: a call carries one such
    /// act at most, so each settles alone.
    pub claims_the_end: bool,
    pub draw: Draw,
}

const fn row(dim: Dim, word: &'static str, pct: u64, needs: Needs, draw: Draw) -> Row {
    Row { dim, word, default_pct: pct, needs, claims_the_end: false, draw }
}

const fn claiming(dim: Dim, word: &'static str, pct: u64, needs: Needs, draw: Draw) -> Row {
    Row { dim, word, default_pct: pct, needs, claims_the_end: true, draw }
}

const LIVE: Needs = Needs::LIVE_DIALOG;
const LIVE_CLEAN: Needs = Needs::LIVE_DIALOG.and(Needs::CLEAN_NET);
const LIVE_UNCANCELLED: Needs = Needs::LIVE_DIALOG.and(Needs::NO_CANCEL);
const LIVE_PRACKED: Needs = Needs::LIVE_DIALOG.and(Needs::PRACKS_ANSWERED);
const NONE: Needs = Needs::NONE;

/// Every dimension, in [`Dim`] order. The re-attempt goes first among the
/// claims and before the dimensions that ride the call it may reshape.
pub const TABLE: [Row; Dim::COUNT] = [
    row(Dim::Cancel, "cancel", 25, LIVE_UNCANCELLED, Draw::Call(crate::held::cancel)),
    claiming(Dim::Reattempt, "reattempt", 0, LIVE_CLEAN, Draw::Call(crate::reattempt::draw)),
    row(Dim::Jitter, "jitter", 70, NONE, Draw::Call(crate::perturb::jitter)),
    row(Dim::Payload, "payload", 50, NONE, Draw::Call(crate::perturb::payload)),
    row(Dim::Info, "info", 50, LIVE_PRACKED, Draw::Call(crate::perturb::infos)),
    row(Dim::Decor, "decor", 50, NONE, Draw::Party(crate::perturb::decor)),
    row(Dim::Nat, "nat", 20, NONE, Draw::Party(crate::nat::draw)),
    row(Dim::Contact, "contact", 30, NONE, Draw::Party(crate::contact::draw)),
    row(Dim::Tel, "tel", 20, NONE, Draw::Call(crate::tel::draw)),
    row(Dim::Video, "video", 20, NONE, Draw::Party(crate::media::video)),
    row(Dim::Codecs, "codec", 20, NONE, Draw::Party(crate::media::codecs)),
    row(Dim::BareFinal, "bare-final", 30, NONE, Draw::Party(crate::media::bare_final)),
    row(Dim::OriginBreak, "origin-break", 5, NONE, Draw::Call(crate::media::origin_break)),
    row(Dim::Offer, "offer", 50, NONE, Draw::Call(crate::media::offer)),
    row(Dim::AckHold, "ack-hold", 20, LIVE, Draw::Call(crate::holds::hold_ack)),
    row(Dim::Answers, "answers", 20, NONE, Draw::Call(crate::holds::hold_answers)),
    row(Dim::PrackHold, "prack-hold", 20, LIVE, Draw::Call(crate::holds::hold_prack)),
    row(
        Dim::Stray,
        "stray",
        10,
        LIVE_PRACKED.and(Needs::NO_CANCEL),
        Draw::Call(crate::stray::in_call),
    ),
    claiming(Dim::StrayLate, "stray-late", 10, LIVE_UNCANCELLED, Draw::Call(crate::stray::late)),
    claiming(
        Dim::Copy,
        "copy",
        0,
        LIVE_CLEAN.and(Needs::TWO_PARTIES),
        Draw::Call(crate::copies::draw),
    ),
    row(Dim::Source, "source", 15, NONE, Draw::Audio),
    row(Dim::Leap, "leap", 12, NONE, Draw::Audio),
    row(Dim::Silence, "silence", 10, NONE, Draw::Audio),
    row(Dim::Marker, "marker", 8, NONE, Draw::Audio),
    row(Dim::Digits, "digits", 60, NONE, Draw::Audio),
    row(Dim::Loss, "loss", 8, NONE, Draw::Audio),
    row(Dim::Outage, "outage", 5, NONE, Draw::Audio),
    row(Dim::Late, "late", 8, NONE, Draw::Audio),
    row(Dim::Twice, "twice", 6, NONE, Draw::Audio),
    row(Dim::Stranger, "stranger", 8, NONE, Draw::Audio),
    row(Dim::EarlyTalk, "early-talk", 25, NONE, Draw::Audio),
    row(Dim::Move, "move", 15, NONE, Draw::Audio),
    row(Dim::Refer, "refer", 10, NONE, Draw::Audio),
    row(Dim::LostMessage, "lost-message", 0, NONE, Draw::Network),
];

/// Whether `dim`, whose draw takes nothing from its stream, falls on each of
/// the first `N` parties of the call of `seed`, told before the call is built.
pub fn falls_on<const N: usize>(dim: Dim, seed: u64, config: &FuzzConfig) -> [bool; N] {
    let mut rng = Rng::new(seed).fork(dim.row().word);
    std::array::from_fn(|_| rng.chance(config.pct(dim)))
}

/// The rate of each dimension, in percent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rates([u64; Dim::COUNT]);

impl Rates {
    /// Each dimension's default.
    pub const DEFAULT: Rates = {
        let mut pct = [0; Dim::COUNT];
        let mut i = 0;
        while i < Dim::COUNT {
            pct[i] = TABLE[i].default_pct;
            i += 1;
        }
        Rates(pct)
    };

    pub fn get(&self, dim: Dim) -> u64 {
        self.0[dim as usize]
    }

    pub fn set(&mut self, dim: Dim, pct: u64) {
        self.0[dim as usize] = pct;
    }

    /// Reads `<word>=<percent>`: the rate of the dimension of that word, of
    /// every one for `all`, of those of the audio for `audio` or of the others
    /// for `signalling`. Any other word or percent is refused.
    pub fn state(&mut self, rate: &str) -> Result<(), String> {
        let (word, pct) = rate.split_once('=').ok_or(format!("{rate:?} holds no ="))?;
        let pct: u64 = pct.parse().map_err(|_| format!("{rate:?} states no percent"))?;
        if pct > 100 {
            return Err(format!("{rate:?} is over 100 percent"));
        }
        let holds = |row: &&Row| match word {
            "all" => true,
            "audio" => matches!(row.draw, Draw::Audio),
            "signalling" => !matches!(row.draw, Draw::Audio),
            _ => row.word == word,
        };
        let named: Vec<_> = TABLE.iter().filter(holds).map(|row| row.dim).collect();
        if named.is_empty() {
            let words: Vec<_> = TABLE.iter().map(|row| row.word).collect();
            return Err(format!(
                "{word:?} is none of all, audio, signalling, {}",
                words.join(", ")
            ));
        }
        named.into_iter().for_each(|dim| self.set(dim, pct));
        Ok(())
    }
}

/// What a call is, as the dimensions' needs and claims read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallFacts {
    pub met: Needs,
    /// A party already acts once the call ended.
    pub end_claimed: bool,
}

impl CallFacts {
    pub fn of(call: &ActorCall, config: &FuzzConfig) -> Self {
        let mut met = Needs::NONE;
        let mut meet = |holds: bool, needs: Needs| {
            if holds {
                met = met.and(needs);
            }
        };
        meet(!call.silent(), Needs::LIVE_DIALOG);
        meet(!config.lossy && !config.echoes, Needs::CLEAN_NET);
        meet(!crate::wrap::caller_cancels(call), Needs::NO_CANCEL);
        meet(call.actors.len() >= 2, Needs::TWO_PARTIES);
        meet(call.actors.iter().all(|a| a.answers.prack != Reply::Never), Needs::PRACKS_ANSWERED);
        let end_claimed = call
            .actors
            .iter()
            .any(|a| a.side_acts.after_the_call() || a.side_acts.reattempt.is_some());
        CallFacts { met, end_claimed }
    }

    /// Whether `row` may be drawn on the call.
    pub fn admit(&self, row: &Row) -> bool {
        row.needs.within(self.met) && !(row.claims_the_end && self.end_claimed)
    }
}

/// Draw `dims` on `call`, each from its own stream of `rng`, at its rate in
/// `config`, where the call as it then stands admits it, each change named in
/// `notes`.
pub fn draw(
    rng: &Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
    dims: &[Dim],
) {
    for &dim in dims {
        let row = dim.row();
        let pct = config.pct(dim);
        if pct == 0 || !CallFacts::of(call, config).admit(row) {
            continue;
        }
        let rng = &mut rng.fork(row.word);
        match row.draw {
            Draw::Call(draw) => {
                if rng.chance(pct) {
                    draw(rng, call, config, notes);
                }
            }
            Draw::Party(draw) => {
                for actor in &mut call.actors {
                    if rng.chance(pct) {
                        draw(rng, actor, config, notes);
                    }
                }
            }
            Draw::Audio | Draw::Network => {}
        }
    }
}

#[cfg(test)]
mod tests;
