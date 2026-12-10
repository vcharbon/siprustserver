//! The **call-shape generator**: the cross product of eight dimensions of a
//! forked-or-not call through a B2BUA ([`Cell`]), the RFC-legality filter over
//! it ([`compatible`], [`compatible_cells`]), each cell's [`ShapePlan`]
//! ([`plan`]), and the fixed sample a default test lane runs ([`sample`]).
//!
//! Every cell is a full, properly terminated call on a [`Establishment::Held`]
//! callee: the nets that judge it (the RFC audit, the simulated UAs' dialog
//! tables, the SUT's own checks) turn a wrong state it reaches into a failure
//! without a rule written for that cell.

use scenario_harness::actor::{CodecChange, Reoffer, Stance};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::binder::RouteBinder;
use crate::plan::{
    ByeFeed, CancelAt, DwellKnob, EarlyMethod, Establishment, ForkWinner, Forks, Hangup, Party,
    Script, ShapePlan, Stage, Teardown, Transfer,
};

mod sample;
pub use sample::sample;

/// The refer key the reference decision engine authorizes a transfer under.
pub const REFER_KEY: &str = "refer-allow-c";

/// The fork tags a forked cell rings under.
const FORK_TAGS: &[&str] = &["fk1", "fk2"];
/// How many early requests an early stage sends: two, so the sender's CSeq
/// sequence on the early dialog runs past the INVITE's own number.
const EARLY_COUNT: u32 = 2;
/// A short talk: well inside every SUT timer.
const SHORT_TALK: Duration = Duration::from_secs(1);
/// A talk past the keepalive interval a harness B2BUA runs with (30 s), so
/// the SUT's keepalive requests reach both parties mid-call.
const PAST_KEEPALIVE: Duration = Duration::from_secs(35);

/// A talk past the 64·T1 (32 s) timeout of every PRACK or NOTIFY a silent
/// party leaves open, so the call outlives it (RFC 3261 §17.1.2.2).
const PAST_TIMER_F: Duration = Duration::from_secs(40);

/// Who sends the in-dialog requests of the cell (the early ones and the one
/// after the answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sender {
    Caller,
    Callee,
}

/// The requests sent on the early dialog, before the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Early {
    None,
    /// Two UPDATEs, each carrying the sender's session description as an
    /// offer.
    Update,
    /// Two bodiless INFOs.
    Info,
    /// The callee's two UPDATE offers, the first crossing the caller's PRACK
    /// of a second reliable provisional.
    UpdateCrossingPrack,
    /// One UPDATE offer from each party at once.
    UpdateGlare,
}

/// The request sent once the call is answered; a BYE there means the
/// teardown is the only act after the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AfterAnswer {
    Reinvite,
    Update,
    Options,
    Bye,
    /// Both parties re-INVITE at once (RFC 3261 §14.1).
    GlareReinvite,
    /// Both parties UPDATE at once (RFC 3311 §5.2).
    GlareUpdate,
    /// The caller re-INVITEs while the callee UPDATEs.
    GlareMixed,
    /// Both parties send an INFO at once (RFC 6086).
    GlareInfo,
    /// The sender holds the call by a send-only re-INVITE, then resumes it.
    Hold,
    /// The sender holds the call by an inactive UPDATE, then resumes it.
    HoldUpdate,
    /// The sender adds a video stream by re-INVITE, then takes it down.
    Video,
    /// The sender adds a video stream by UPDATE, then takes it down.
    VideoUpdate,
    /// The sender narrows its audio codecs to PCMU by re-INVITE, then
    /// restores them.
    Narrow,
    /// The sender moves telephone-event to another payload type by UPDATE,
    /// then restores its codecs.
    Renumber,
    /// The sender drops telephone-event by UPDATE and keeps PCMU and PCMA for
    /// the rest of the call, the transfer included.
    TrimKept,
}

/// The blind transfer (RFC 3515) the callee makes once the call is answered
/// and its request after the answer is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transferred {
    None,
    /// To charlie, who answers; the caller then talks to charlie.
    Blind,
    /// To charlie, who declines.
    Declined,
    /// To charlie, the transferor hanging up its own leg at a phase.
    Hangup(Hangup),
}

/// The early dialog that answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Winner {
    /// No fork: the one early dialog answers.
    Sole,
    /// Two forks rang; the first answers.
    First,
    /// Two forks rang; the later one answers.
    Later,
    /// Two forks rang; a fork that sent no provisional answers (RFC 3261
    /// §12.1.2, §13.2.2.4).
    Unrung,
}

/// How the call ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ending {
    CallerBye,
    CalleeBye,
    Cancel(CancelAt),
    /// The caller never ACKs the answer; the system under test gives up and
    /// BYEs both parties (RFC 3261 §13.3.1.4).
    AckWithheld,
    /// The caller never ACKs the answer and BYEs after the talk.
    ByeBeforeAck,
    /// The callee never answers the system's keepalive OPTIONS; the system
    /// gives up on it and BYEs both parties (RFC 3261 §12.2.1.2).
    KeepaliveUnanswered,
    /// The caller never PRACKs the callee's reliable provisional; the callee
    /// rejects the INVITE at 64·T1 (RFC 3262 §3).
    PrackWithheld,
    /// The callee never answers the caller's PRACK; the caller BYEs once every
    /// PRACK transaction timed out (RFC 3261 §17.1.2.2).
    PrackUnanswered,
    /// The transferor never answers its REFER's NOTIFYs; the caller BYEs once
    /// every NOTIFY transaction timed out (RFC 6665 §4.1.2.2).
    NotifyUnanswered,
    /// The party that answered the re-INVITE BYEs right after its 2xx: the
    /// BYE and the ACK to that 2xx cross (RFC 3261 §13.3.1.4, §15).
    ByeCrossingAck,
}

/// How long the parties talk before the teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Talk {
    Short,
    PastKeepalive,
}

/// One generated call shape: one value of every dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cell {
    pub sender: Sender,
    pub early: Early,
    pub after: AfterAnswer,
    pub winner: Winner,
    /// Whether the callee's provisionals are reliable (RFC 3262).
    pub reliable: bool,
    pub ending: Ending,
    pub talk: Talk,
    pub transfer: Transferred,
}

const SENDERS: [Sender; 2] = [Sender::Caller, Sender::Callee];
const EARLIES: [Early; 5] =
    [Early::None, Early::Update, Early::Info, Early::UpdateCrossingPrack, Early::UpdateGlare];
const AFTERS: [AfterAnswer; 15] = [
    AfterAnswer::Reinvite,
    AfterAnswer::Update,
    AfterAnswer::Options,
    AfterAnswer::Bye,
    AfterAnswer::GlareReinvite,
    AfterAnswer::GlareUpdate,
    AfterAnswer::GlareMixed,
    AfterAnswer::GlareInfo,
    AfterAnswer::Hold,
    AfterAnswer::HoldUpdate,
    AfterAnswer::Video,
    AfterAnswer::VideoUpdate,
    AfterAnswer::Narrow,
    AfterAnswer::Renumber,
    AfterAnswer::TrimKept,
];
const WINNERS: [Winner; 4] = [Winner::Sole, Winner::First, Winner::Later, Winner::Unrung];
const RELIABLES: [bool; 2] = [false, true];
const ENDINGS: [Ending; 15] = [
    Ending::CallerBye,
    Ending::CalleeBye,
    Ending::Cancel(CancelAt::BeforeProvisional),
    Ending::Cancel(CancelAt::CrossingProvisional),
    Ending::Cancel(CancelAt::AfterProvisional),
    Ending::Cancel(CancelAt::AfterProvisionalThenEarlyBye),
    Ending::Cancel(CancelAt::CrossingFinal),
    Ending::Cancel(CancelAt::AfterFinal),
    Ending::AckWithheld,
    Ending::ByeBeforeAck,
    Ending::KeepaliveUnanswered,
    Ending::PrackWithheld,
    Ending::PrackUnanswered,
    Ending::NotifyUnanswered,
    Ending::ByeCrossingAck,
];
const TALKS: [Talk; 2] = [Talk::Short, Talk::PastKeepalive];
const TRANSFERS: [Transferred; 7] = [
    Transferred::None,
    Transferred::Blind,
    Transferred::Declined,
    Transferred::Hangup(Hangup::BeforeTargetAnswer),
    Transferred::Hangup(Hangup::DuringTargetRealign),
    Transferred::Hangup(Hangup::DuringCallerRealign),
    Transferred::Hangup(Hangup::AtMerge),
];

impl AfterAnswer {
    /// Whether both parties send the request after the answer.
    pub fn both_send(self) -> bool {
        matches!(
            self,
            AfterAnswer::GlareReinvite
                | AfterAnswer::GlareUpdate
                | AfterAnswer::GlareMixed
                | AfterAnswer::GlareInfo
        )
    }
}

/// The cell where the callee sends early UPDATEs, then a re-INVITE after the
/// answer: its requests after the answer must continue the CSeq sequence its
/// early ones started (RFC 3261 §12.2.1.1).
pub const CALLEE_EARLY_UPDATES_THEN_REINVITE: Cell = Cell {
    sender: Sender::Callee,
    early: Early::Update,
    after: AfterAnswer::Reinvite,
    winner: Winner::Sole,
    reliable: true,
    ending: Ending::CallerBye,
    talk: Talk::Short,
    transfer: Transferred::None,
};

/// Every cell of the cross product, in a fixed order, the RFC-illegal ones
/// included ([`compatible`] says which and why).
pub fn cells() -> Vec<Cell> {
    let mut all = Vec::new();
    for sender in SENDERS {
        for early in EARLIES {
            for after in AFTERS {
                for winner in WINNERS {
                    for reliable in RELIABLES {
                        for ending in ENDINGS {
                            for talk in TALKS {
                                for transfer in TRANSFERS {
                                    all.push(Cell {
                                        sender,
                                        early,
                                        after,
                                        winner,
                                        reliable,
                                        ending,
                                        talk,
                                        transfer,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    all
}

/// The [`compatible`] cells, in [`cells`] order, listed once per process.
pub fn compatible_cells() -> &'static [Cell] {
    static CELLS: std::sync::OnceLock<Vec<Cell>> = std::sync::OnceLock::new();
    CELLS.get_or_init(|| cells().into_iter().filter(|c| compatible(c).is_ok()).collect())
}

/// Whether `cell` is a legal call, or why not: the rules a cell breaks before
/// its plan is drawn, then those its plan breaks ([`ShapePlan::validate`]).
pub fn compatible(cell: &Cell) -> Result<(), &'static str> {
    cell_rules(cell)?;
    plan(cell, crate::shapes::default_binder())
        .validate()
        .map_err(|_| "the cell's plan breaks a rule of its own validation")
}

fn cell_rules(cell: &Cell) -> Result<(), &'static str> {
    let cancelled = matches!(cell.ending, Ending::Cancel(_));
    if cancelled && cell.after != AfterAnswer::Bye {
        return Err("a cancelled call has no talk phase: its only act after an answer is the BYE");
    }
    if cancelled && cell.talk != Talk::Short {
        return Err("a cancelled call has no talk phase to hold");
    }
    let silent = SILENT.contains(&cell.ending);
    if silent && (cell.after != AfterAnswer::Bye || cell.talk != Talk::Short) {
        return Err("a silent party's call plays nothing but its ending after the answer");
    }
    if silent && cell.transfer != Transferred::None {
        return Err("a silent party's call ends by its silence: nothing is transferred");
    }
    if matches!(cell.ending, Ending::PrackWithheld | Ending::PrackUnanswered)
        && (!cell.reliable || cell.early != Early::None || cell.winner != Winner::Sole)
    {
        return Err("a silent PRACK needs one reliable early dialog with nothing sent on it");
    }
    let notify = cell.ending == Ending::NotifyUnanswered;
    let plain = matches!(cell.transfer, Transferred::Blind | Transferred::Declined);
    if notify && (!plain || cell.after != AfterAnswer::Bye) {
        return Err("an unanswered NOTIFY needs a transfer with no hang-up, and nothing else");
    }
    if notify && cell.talk != Talk::Short {
        return Err("an unanswered NOTIFY's call talks past its timeout on its own");
    }
    if cell.ending == Ending::ByeCrossingAck
        && (cell.after != AfterAnswer::Reinvite
            || cell.talk != Talk::Short
            || cell.transfer != Transferred::None)
    {
        return Err("a BYE crossing the re-INVITE's ACK ends the call on that re-INVITE alone");
    }
    if cancelled && cell.transfer != Transferred::None {
        return Err("a cancelled call is never answered, so nothing is transferred");
    }
    if cell.transfer == Transferred::Hangup(Hangup::BeforeTargetAnswer)
        && cell.ending != Ending::CallerBye
    {
        return Err("the transferor's early BYE ends the call: no callee is left to hang up");
    }
    if matches!(
        cell.ending,
        Ending::Cancel(CancelAt::BeforeProvisional | CancelAt::CrossingProvisional)
    ) && cell.early != Early::None
    {
        return Err("a CANCEL before the provisional leaves no early dialog to send on");
    }
    if cell.early == Early::UpdateCrossingPrack && cell.sender == Sender::Caller {
        return Err("the PRACK an UPDATE crosses is the caller's, so the UPDATE is the callee's");
    }
    if cell.early == Early::UpdateGlare && cell.sender == Sender::Callee {
        return Err("both parties send the early UPDATE, so the sender is moot \
                    (the caller's cell stands for it)");
    }
    if matches!(cell.early, Early::Update | Early::UpdateCrossingPrack | Early::UpdateGlare)
        && !cell.reliable
    {
        return Err("RFC 3311 §5.1: an early UPDATE offer needs the INVITE's answer, \
                    which only a reliable provisional carries");
    }
    if cell.early != Early::None && cell.sender == Sender::Callee && !cell.reliable {
        return Err("RFC 3262: the callee learns the caller holds its early dialog \
                    only from the PRACK");
    }
    if cell.early == Early::None && cell.after.both_send() && cell.sender == Sender::Callee {
        return Err("both parties send the request after the answer, so the sender is moot \
                    (the caller's cell stands for it)");
    }
    if cell.early == Early::None && cell.after == AfterAnswer::Bye && cell.sender == Sender::Callee
    {
        return Err("no in-dialog request is sent, so the sender is moot (the caller's cell \
                    stands for it)");
    }
    Ok(())
}

/// The endings that leave a party silent: its call plays only that ending after
/// the answer, and no probe follows.
const SILENT: [Ending; 5] = [
    Ending::AckWithheld,
    Ending::ByeBeforeAck,
    Ending::KeepaliveUnanswered,
    Ending::PrackWithheld,
    Ending::PrackUnanswered,
];

/// The [`ShapePlan`] of a [`compatible`] cell, routed through `binder`.
pub fn plan(cell: &Cell, binder: Arc<dyn RouteBinder>) -> ShapePlan {
    let forks = match cell.winner {
        Winner::Sole => Forks::Sole,
        Winner::First => Forks::Forked { tags: FORK_TAGS, winner: ForkWinner::Tag(FORK_TAGS[0]) },
        Winner::Later => Forks::Forked { tags: FORK_TAGS, winner: ForkWinner::Tag(FORK_TAGS[1]) },
        Winner::Unrung => Forks::Forked { tags: FORK_TAGS, winner: ForkWinner::Unrung },
    };
    let by = match cell.sender {
        Sender::Caller => Party::Caller,
        Sender::Callee => Party::Callee,
    };
    let mut stages = Vec::new();
    match cell.early {
        Early::None => {}
        Early::Update => {
            stages.push(Stage::Early { by, method: EarlyMethod::Update, count: EARLY_COUNT })
        }
        Early::Info => {
            stages.push(Stage::Early { by, method: EarlyMethod::Info, count: EARLY_COUNT })
        }
        Early::UpdateGlare => {
            stages.push(Stage::Early { by, method: EarlyMethod::UpdateGlare, count: 1 })
        }
        Early::UpdateCrossingPrack => stages.push(Stage::Early {
            by,
            method: EarlyMethod::UpdateCrossingPrack,
            count: EARLY_COUNT,
        }),
    }
    let glare = |caller, callee| Stage::Glare { caller, callee };
    let (reinvite, update) = (Script::Reinvite { n: 1 }, Script::UpdatePostConnect);
    let script = match cell.after {
        AfterAnswer::Reinvite => Some(reinvite),
        AfterAnswer::Update => Some(update),
        AfterAnswer::Options => Some(Script::Ping),
        AfterAnswer::Hold => Some(Script::Hold { stance: Stance::SendOnly, by: Reoffer::Reinvite }),
        AfterAnswer::HoldUpdate => {
            Some(Script::Hold { stance: Stance::Inactive, by: Reoffer::Update })
        }
        AfterAnswer::Video => Some(Script::Video { by: Reoffer::Reinvite }),
        AfterAnswer::VideoUpdate => Some(Script::Video { by: Reoffer::Update }),
        AfterAnswer::Narrow => {
            Some(Script::Codecs { change: CodecChange::Narrow, by: Reoffer::Reinvite })
        }
        AfterAnswer::Renumber => {
            Some(Script::Codecs { change: CodecChange::Renumber, by: Reoffer::Update })
        }
        AfterAnswer::TrimKept => {
            Some(Script::CodecsKept { change: CodecChange::Trim, by: Reoffer::Update })
        }
        AfterAnswer::Bye => None,
        AfterAnswer::GlareReinvite => {
            stages.push(glare(reinvite, reinvite));
            None
        }
        AfterAnswer::GlareUpdate => {
            stages.push(glare(update, update));
            None
        }
        AfterAnswer::GlareMixed => {
            stages.push(glare(reinvite, update));
            None
        }
        AfterAnswer::GlareInfo => {
            stages.push(glare(Script::Info, Script::Info));
            None
        }
    };
    if let Some(script) = script {
        stages.push(match by {
            Party::Caller => Stage::Script(script),
            Party::Callee => Stage::Callee(script),
        });
    }
    let refer_key = REFER_KEY.to_string();
    match cell.transfer {
        Transferred::None => {}
        Transferred::Blind => {
            stages.push(Stage::Transfer(Transfer::Blind { refer_key, hangup: None }))
        }
        Transferred::Declined => {
            stages.push(Stage::Transfer(Transfer::BlindDeclined { refer_key, code: 603 }))
        }
        Transferred::Hangup(h) => {
            stages.push(Stage::Transfer(Transfer::Blind { refer_key, hangup: Some(h) }))
        }
    }
    let talk = DwellKnob::Fixed(match cell.talk {
        Talk::Short => SHORT_TALK,
        Talk::PastKeepalive => PAST_KEEPALIVE,
    });
    let teardown = match cell.ending {
        Ending::CallerBye => Teardown::CallerBye { after: talk, feed: ByeFeed::NoFeed },
        Ending::CalleeBye => Teardown::CalleeBye { after: talk },
        Ending::Cancel(at) => Teardown::Cancel(at),
        Ending::AckWithheld => Teardown::AckWithheld { bye: None },
        Ending::ByeBeforeAck => Teardown::AckWithheld { bye: Some(talk) },
        Ending::KeepaliveUnanswered => Teardown::KeepaliveUnanswered,
        Ending::PrackWithheld => Teardown::PrackWithheld,
        Ending::PrackUnanswered => {
            Teardown::PrackUnanswered { after: DwellKnob::Fixed(PAST_TIMER_F) }
        }
        Ending::NotifyUnanswered => {
            Teardown::NotifyUnanswered { after: DwellKnob::Fixed(PAST_TIMER_F) }
        }
        Ending::ByeCrossingAck => Teardown::ReinviteAnswererBye,
    };
    ShapePlan {
        id: "generated_cell",
        binder,
        establish: Establishment::Held { forks, reliable: cell.reliable },
        stages,
        teardown,
        ringing_gate: false,
        stamp_connected: false,
    }
}

/// Whether a call ending with `ending` sends no probe: a silent party's, an
/// unanswered NOTIFY's, and one whose BYE must follow its re-INVITE's ACK at
/// once.
fn unprobed(ending: Ending) -> bool {
    SILENT.contains(&ending) || matches!(ending, Ending::NotifyUnanswered | Ending::ByeCrossingAck)
}

/// [`plan`] with a probe ([`Script::Ping`]) from each party after the answer
/// and after each episode the call plays on its dialog (a script other than a
/// probe, or a glare),
/// up to a transfer, which moves the dialog. A cancelled call is unanswered,
/// and a silent party's call plays only its ending after the answer: neither
/// probes.
pub fn probed_plan(cell: &Cell, binder: Arc<dyn RouteBinder>) -> ShapePlan {
    let mut plan = plan(cell, binder);
    let unprobed = unprobed(cell.ending);
    if matches!(cell.ending, Ending::Cancel(_)) || unprobed {
        return plan;
    }
    let probes = || [Stage::Script(Script::Ping), Stage::Callee(Script::Ping)];
    let mut stages = Vec::new();
    let (mut answered, mut moved) = (false, false);
    for stage in plan.stages {
        let early = matches!(stage, Stage::Early { .. });
        if !early && !answered {
            answered = true;
            stages.extend(probes());
        }
        moved |= matches!(stage, Stage::Transfer(_));
        let probe = matches!(stage, Stage::Script(Script::Ping) | Stage::Callee(Script::Ping));
        let episode = !moved
            && !probe
            && matches!(stage, Stage::Script(_) | Stage::Callee(_) | Stage::Glare { .. });
        stages.push(stage);
        if episode {
            stages.extend(probes());
        }
    }
    if !answered {
        stages.extend(probes());
    }
    plan.stages = stages;
    plan
}

impl fmt::Display for Cell {
    /// Every dimension's value, in one line: `by=… early=… then=… win=…
    /// 1xx=… end=… talk=… xfer=…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sender = match self.sender {
            Sender::Caller => "caller",
            Sender::Callee => "callee",
        };
        let early = match self.early {
            Early::None => "none",
            Early::Update => "update",
            Early::Info => "info",
            Early::UpdateCrossingPrack => "update-x-prack",
            Early::UpdateGlare => "update-glare",
        };
        let after = match self.after {
            AfterAnswer::Reinvite => "reinvite",
            AfterAnswer::Update => "update",
            AfterAnswer::Options => "options",
            AfterAnswer::Bye => "bye",
            AfterAnswer::GlareReinvite => "glare-reinvite",
            AfterAnswer::GlareUpdate => "glare-update",
            AfterAnswer::GlareInfo => "glare-info",
            AfterAnswer::GlareMixed => "glare-mixed",
            AfterAnswer::Hold => "hold",
            AfterAnswer::HoldUpdate => "hold-update",
            AfterAnswer::Video => "video",
            AfterAnswer::VideoUpdate => "video-update",
            AfterAnswer::Narrow => "narrow",
            AfterAnswer::Renumber => "renumber",
            AfterAnswer::TrimKept => "trim-kept",
        };
        let winner = match self.winner {
            Winner::Sole => "sole",
            Winner::First => "first-fork",
            Winner::Later => "later-fork",
            Winner::Unrung => "unrung-fork",
        };
        let reliable = if self.reliable { "reliable" } else { "plain" };
        let ending = match self.ending {
            Ending::CallerBye => "caller-bye",
            Ending::CalleeBye => "callee-bye",
            Ending::Cancel(CancelAt::BeforeProvisional) => "cancel-before-1xx",
            Ending::Cancel(CancelAt::CrossingProvisional) => "cancel-crossing-1xx",
            Ending::Cancel(CancelAt::AfterProvisional) => "cancel-after-1xx",
            Ending::Cancel(CancelAt::AfterProvisionalThenEarlyBye) => "cancel-then-early-bye",
            Ending::Cancel(CancelAt::CrossingFinal) => "cancel-crossing-final",
            Ending::Cancel(CancelAt::AfterFinal) => "cancel-after-final",
            Ending::AckWithheld => "ack-withheld",
            Ending::ByeBeforeAck => "bye-before-ack",
            Ending::KeepaliveUnanswered => "keepalive-unanswered",
            Ending::PrackWithheld => "prack-withheld",
            Ending::PrackUnanswered => "prack-unanswered",
            Ending::NotifyUnanswered => "notify-unanswered",
            Ending::ByeCrossingAck => "bye-crossing-ack",
        };
        let talk = match self.talk {
            Talk::Short => "short",
            Talk::PastKeepalive => "past-keepalive",
        };
        let transfer = match self.transfer {
            Transferred::None => "none",
            Transferred::Blind => "blind",
            Transferred::Declined => "declined",
            Transferred::Hangup(Hangup::BeforeTargetAnswer) => "bye-before-target-answer",
            Transferred::Hangup(Hangup::DuringTargetRealign) => "bye-in-target-realign",
            Transferred::Hangup(Hangup::DuringCallerRealign) => "bye-in-caller-realign",
            Transferred::Hangup(Hangup::AtMerge) => "bye-at-merge",
        };
        write!(
            f,
            "by={sender} early={early} then={after} win={winner} 1xx={reliable} \
             end={ending} talk={talk} xfer={transfer}"
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::sample::coordinates;
    use super::*;
    use crate::shapes::default_binder;

    /// The cross product, the count of its legal cells, and a plan the
    /// parties may refuse a renegotiation on exactly where nothing is
    /// transferred.
    #[test]
    fn the_cross_product_holds_its_legal_cells() {
        let all = cells();
        let n = 2 * EARLIES.len() * AFTERS.len() * 4 * 2 * ENDINGS.len() * 2 * TRANSFERS.len();
        assert_eq!(all.len(), n);
        assert_eq!(compatible_cells().len(), COMPATIBLE_CELLS);
        for cell in compatible_cells() {
            let refusable = plan(cell, default_binder()).refusable();
            assert_eq!(refusable, cell.transfer == Transferred::None, "{cell}");
        }
    }

    const COMPATIBLE_CELLS: usize = 16506;

    /// Each party probes once answered and after each episode on its dialog,
    /// never after a transfer moved it, and a cancelled call or one whose ACK
    /// is withheld probes nothing.
    #[test]
    fn a_probed_plan_probes_after_the_answer_and_each_episode() {
        let kind = |s: &Stage| match s {
            Stage::Script(Script::Ping) | Stage::Callee(Script::Ping) => 'p',
            Stage::Early { .. } => 'e',
            Stage::Transfer(_) => 't',
            Stage::Script(_) | Stage::Callee(_) | Stage::Glare { .. } => 's',
        };
        let mut seen = HashSet::new();
        for cell in cells().iter().filter(|c| compatible(c).is_ok()) {
            let probed = probed_plan(cell, default_binder());
            probed.validate().unwrap_or_else(|e| panic!("{cell}: {e:?}"));
            let bare: String = plan(cell, default_binder()).stages.iter().map(kind).collect();
            let got: String = probed.stages.iter().map(kind).collect();
            let unprobed = unprobed(cell.ending);
            let want = if matches!(cell.ending, Ending::Cancel(_)) || unprobed {
                bare.clone()
            } else {
                let early = bare.chars().take_while(|c| *c == 'e').count();
                let (head, tail) = bare.split_at(early);
                let mut moved = false;
                let tail: String = tail
                    .chars()
                    .map(|c| {
                        moved |= c == 't';
                        if c == 's' && !moved {
                            "spp".to_string()
                        } else {
                            c.to_string()
                        }
                    })
                    .collect();
                format!("{head}pp{tail}")
            };
            assert_eq!(got, want, "{cell}");
            seen.insert(got);
        }
        assert!(seen.iter().any(|s| s.contains("sppt")), "a probe precedes a transfer");
    }

    /// The sample starts with the reality-check cell, holds every value of
    /// every dimension, and only legal cells.
    #[test]
    fn the_sample_covers_every_value() {
        let sample = sample();
        assert_eq!(sample[0], CALLEE_EARLY_UPDATES_THEN_REINVITE);
        assert!(sample.iter().all(|c| compatible(c).is_ok()));
        for dim in 0..coordinates(&sample[0]).len() {
            let legal: HashSet<usize> = cells()
                .iter()
                .filter(|c| compatible(c).is_ok())
                .map(|c| coordinates(c)[dim].1)
                .collect();
            let seen: HashSet<usize> = sample.iter().map(|c| coordinates(c)[dim].1).collect();
            assert_eq!(seen, legal, "dimension {dim}");
        }
    }

    /// An early UPDATE on plain provisionals is refused, with the RFC's word.
    #[test]
    fn an_unreliable_early_update_is_refused() {
        let cell = Cell { reliable: false, ..CALLEE_EARLY_UPDATES_THEN_REINVITE };
        assert!(compatible(&cell).unwrap_err().starts_with("RFC 3311 §5.1"));
    }
}
