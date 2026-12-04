//! The streams the property's parties play. A fork plays a new stream (a
//! new SSRC, RFC 3550 §8) each time it goes from attached to not attached or
//! back, so its packets sent while it is not attached, before the answer,
//! carry SSRCs of their own: the relay forwards none of them, and its
//! copies of an attached fork's stream skip nothing it kept. Those streams
//! are gated: the fork speaks under its own answer, and the relay owes
//! nothing of them.
//!
//! A dialog the cap dropped that comes back is a new dialog to the core,
//! with no `P-Early-Media` of its own, while the media rules keep the one it
//! stated before. So before the answer such a dialog plays a stream of its
//! own, attached or not, and so does the caller while it is attached; on
//! those streams alone the `media-direction` rule is waived.
//!
//! At a re-route the caller is sent no 199 (RFC 6228) for the failed
//! attempt's early dialogs, so the media rules keep such a dialog, and its
//! `P-Early-Media`, ahead of the new attempt's. So where the failed attempt
//! held a dialog whose `P-Early-Media` narrowed the caller's direction, the
//! caller plays a stream of her own from the re-route to the answer, and on
//! that stream alone the `media-direction` rule is waived.
//!
//! The caller plays a new stream at each change of the dialog attached and
//! at the answer, so each of her streams before the answer reaches one early
//! dialog. On those streams alone the `media-sequence` rule is waived: her
//! stream toward one dialog skips nothing another took.
//!
//! Every other stream, and every stream after the answer, stays gated; the
//! sets of streams the other rules waive never meet.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use media_harness::player::{Player, Script, Sent, Verb};
use scenario_harness::{Harness, RunReport, WaiverScope};
use tokio::task::JoinHandle;

/// The rule waived on a stream a dialog the cap dropped earlier plays before
/// the answer, and on the caller's while that dialog is attached.
const RETURNED_RULE: &str = "media-direction";

/// The rule waived on the caller's stream from a re-route past a narrowing
/// to the answer.
const REROUTED_RULE: &str = "media-direction";

/// The rule waived on the caller's streams before the answer.
const SEQUENCE_RULE: &str = "media-sequence";

/// The relay's party name.
const RELAY: &str = "relay";

/// The caller's media party name.
const CALLER: &str = "alice-media";

/// What a fork's stream is played under: `attached`, and `returned`, a
/// dialog the cap dropped earlier, before the answer.
type Under = (bool, bool);

/// What the caller's stream is played under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerUnder {
    Gated,
    /// A dialog the cap dropped earlier is attached before the answer.
    Returned,
    /// The call was routed again past an attempt whose dialog's
    /// `P-Early-Media` narrowed her direction, and is not answered yet.
    Rerouted,
}

impl CallerUnder {
    /// The caller's state while a `returned` dialog is attached, or in a
    /// re-route's window past a narrowing (`rerouted`), never both.
    pub fn of(returned: bool, rerouted: bool) -> Self {
        assert!(
            !(returned && rerouted),
            "a returned dialog is attached in a re-route's window past a narrowing"
        );
        match (returned, rerouted) {
            (true, _) => Self::Returned,
            (_, true) => Self::Rerouted,
            _ => Self::Gated,
        }
    }
}

/// Where the caller's stream goes: the callee side's address and whether
/// the call is answered.
pub type Toward = (SocketAddr, bool);

/// Each party's last play, by the player's index (the caller's apart), and
/// the SSRCs of every stream played while not attached, while attached, by
/// a returned dialog or the caller while one is attached, the caller's in a
/// re-route's window
/// past a narrowing, and the caller's before the answer.
#[derive(Debug, Default)]
pub struct Streams {
    last: Vec<Option<Under>>,
    caller_last: Option<(CallerUnder, Toward)>,
    detached: BTreeSet<u32>,
    attached: BTreeSet<u32>,
    returned: BTreeSet<u32>,
    caller_returned: BTreeSet<u32>,
    rerouted: BTreeSet<u32>,
    caller_gated: BTreeSet<u32>,
    caller_early: BTreeSet<u32>,
    caller_answered: BTreeSet<u32>,
}

/// The waived findings of a run, by the stream's shape: a returned dialog's
/// own apart from the caller's while one is attached.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Waived {
    pub returned: u64,
    pub returned_caller: u64,
    pub rerouted: u64,
    pub sequence: u64,
}

/// `player`'s play of `samples` to `to`, a new stream (its SSRC then) when
/// `restart`.
fn played(
    player: &Player,
    restart: bool,
    (samples, to): (Vec<i16>, SocketAddr),
) -> (JoinHandle<Sent>, u32) {
    let before = player.ssrc();
    let script = match restart {
        true => Script::new().then(Verb::Restart).then(Verb::Say(samples)),
        false => Script::say(samples),
    };
    let play = player.play(script, to);
    let ssrc = player.ssrc();
    assert_eq!(restart, ssrc != before, "a stream restarts at a change of what it is played under");
    (play, ssrc)
}

impl Streams {
    /// Fork `fork`, the party `party` on `player`, plays `samples` to `to`,
    /// `attached` or not, a returned dialog before the answer where
    /// `returned`: a new stream when either differs from its last play, and
    /// the stream's shape waived when it is returned, attached or not.
    pub fn play(
        &mut self,
        h: &Harness,
        (fork, party): (usize, &str),
        player: &Player,
        under: Under,
        said: (Vec<i16>, SocketAddr),
    ) -> JoinHandle<Sent> {
        if self.last.len() <= fork {
            self.last.resize(fork + 1, None);
        }
        let last = self.last.get(fork).copied().flatten();
        let (play, ssrc) = played(player, last.is_some_and(|was| was != under), said);
        if let Some(slot) = self.last.get_mut(fork) {
            *slot = Some(under);
        }
        match under {
            (_, true) => {
                if self.returned.insert(ssrc) {
                    waive_returned(h, party, ssrc);
                }
            }
            (true, false) => {
                self.attached.insert(ssrc);
            }
            (false, _) => {
                self.detached.insert(ssrc);
            }
        }
        play
    }

    /// The caller, on `player`, plays `samples` to `to`, `under` what she
    /// plays, `toward` the callee side's address, answered or not: a new
    /// stream when either differs from her last play, its `media-direction`
    /// waived unless `Gated`, its `media-sequence` before the answer.
    pub fn caller(
        &mut self,
        h: &Harness,
        player: &Player,
        (under, toward): (CallerUnder, Toward),
        said: (Vec<i16>, SocketAddr),
    ) -> JoinHandle<Sent> {
        let restart = self.caller_last.is_some_and(|was| was != (under, toward));
        let (play, ssrc) = played(player, restart, said);
        self.caller_last = Some((under, toward));
        match toward.1 {
            true => {
                self.caller_answered.insert(ssrc);
            }
            false => {
                if self.caller_early.insert(ssrc) {
                    waive_sequence(h, ssrc);
                }
            }
        }
        match under {
            CallerUnder::Returned => {
                self.caller_returned.insert(ssrc);
                if self.returned.insert(ssrc) {
                    waive_returned(h, CALLER, ssrc);
                }
            }
            CallerUnder::Rerouted => {
                if self.rerouted.insert(ssrc) {
                    waive_rerouted(h, ssrc);
                }
            }
            CallerUnder::Gated => {
                self.caller_gated.insert(ssrc);
            }
        }
        play
    }

    /// The streams waived never carry a packet played under another set, and
    /// the caller's before the answer none after it.
    pub fn assert_apart(&self) {
        let sets =
            [&self.detached, &self.attached, &self.returned, &self.rerouted, &self.caller_gated];
        for (i, one) in sets.iter().enumerate() {
            for other in sets.iter().skip(i + 1) {
                assert!(
                    one.is_disjoint(other),
                    "a stream played under two sets: {one:?} {other:?}"
                );
            }
        }
        assert!(
            self.caller_early.is_disjoint(&self.caller_answered),
            "a caller's stream played before and after the answer"
        );
    }

    /// The findings of `report` its waivers covered, by the stream's shape.
    pub fn waived(&self, report: &RunReport) -> Waived {
        let mut waived = Waived::default();
        for f in report.media_findings().iter().filter(|f| f.gates()) {
            let Some(ssrc) = f.ssrc.map(|s| s.get()) else { continue };
            let rule = f.rule().token();
            if self.caller_early.contains(&ssrc) && rule == SEQUENCE_RULE {
                waived.sequence += 1;
            } else if self.caller_returned.contains(&ssrc) && rule == RETURNED_RULE {
                waived.returned_caller += 1;
            } else if self.returned.contains(&ssrc) && rule == RETURNED_RULE {
                waived.returned += 1;
            } else if self.rerouted.contains(&ssrc) && rule == REROUTED_RULE {
                waived.rerouted += 1;
            }
        }
        waived
    }
}

/// The waiver of the stream `ssrc` of `party`, played while a dialog the cap
/// dropped earlier is attached before the answer.
fn waive_returned(h: &Harness, party: &str, ssrc: u32) {
    let why = "a dialog the cap dropped comes back new to the core, its earlier P-Early-Media kept by the media rules";
    h.waive(WaiverScope::rule(RETURNED_RULE, why).on_party(party).on_stream(ssrc).conditional());
}

/// The waiver of the caller's stream `ssrc`, played before the answer toward
/// one early dialog.
fn waive_sequence(h: &Harness, ssrc: u32) {
    let why = "the caller's stream before the answer reaches the one early dialog attached";
    h.waive(WaiverScope::rule(SEQUENCE_RULE, why).on_party(RELAY).on_stream(ssrc).conditional());
}

/// The waiver of the caller's stream `ssrc`, played from a re-route past an
/// attempt whose dialog's `P-Early-Media` narrowed her direction to the
/// answer.
fn waive_rerouted(h: &Harness, ssrc: u32) {
    let why = "at a re-route the caller is sent no 199 for the failed attempt's early dialogs, whose P-Early-Media the media rules keep";
    h.waive(WaiverScope::rule(REROUTED_RULE, why).on_party(CALLER).on_stream(ssrc).conditional());
}
