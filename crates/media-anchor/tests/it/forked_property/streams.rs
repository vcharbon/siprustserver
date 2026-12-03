//! The streams the property's parties play. A fork plays a new stream (a
//! new SSRC, RFC 3550 §8) each time it goes from attached to not attached or
//! back, so its packets sent while it is not attached, before the answer,
//! carry SSRCs of their own. Those streams alone are waived, for two shapes
//! of the media rules on a fork that is not attached: the rules hold no
//! exchange of that fork's own answer, so its packets are charged to it
//! `before` an exchange or `unstated`; and the rules owe the forwarding of
//! whatever reaches the relay's port, so the relay that drops them is
//! charged `not-forwarded`.
//!
//! A dialog the cap dropped that comes back is a new dialog to the core,
//! with no `P-Early-Media` of its own, while the media rules keep the one it
//! stated before. So while such a dialog is attached before the answer, the
//! caller and that dialog each play a stream of their own, and on those
//! streams alone the `media-direction` rule is waived.
//!
//! At a re-route the caller is sent no 199 (RFC 6228) for the failed
//! attempt's early dialogs, so the media rules keep such a dialog, and its
//! `P-Early-Media`, ahead of the new attempt's. So where the failed attempt
//! held a dialog whose `P-Early-Media` narrowed the caller's direction, the
//! caller plays a stream of her own from the re-route to the answer, and on
//! that stream alone the `media-direction` rule is waived.
//!
//! Every other stream, and every stream after the answer, stays gated; the
//! sets of streams never meet.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use media_harness::player::{Player, Script, Sent, Verb};
use scenario_harness::{Harness, RunReport, WaiverScope};
use tokio::task::JoinHandle;

/// The fork-charged shapes waived on a stream of a fork not attached: the
/// rule and the finding's kind.
const FORK_SHAPES: [(&str, &str); 2] =
    [("media-lifetime", "before"), ("media-address", "unstated")];

/// The relay-charged shape waived on such a stream.
const RELAY_SHAPE: (&str, &str) = ("media-pass-through", "not-forwarded");

/// The rule waived on a stream played while a dialog the cap dropped earlier
/// is attached before the answer.
const RETURNED_RULE: &str = "media-direction";

/// The rule waived on the caller's stream from a re-route past a narrowing
/// to the answer.
const REROUTED_RULE: &str = "media-direction";

/// The relay's party name.
const RELAY: &str = "relay";

/// The caller's media party name.
const CALLER: &str = "alice-media";

/// What a party's stream is played under: `attached` (a fork attached, or
/// the caller), and `returned`, a dialog the cap dropped earlier attached
/// before the answer.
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

/// Each party's last play, by the fork's index (the caller's apart), and
/// the SSRCs of every stream played while not attached, while attached,
/// while a returned dialog is attached, and the caller's in a re-route's
/// window past a narrowing.
#[derive(Debug, Default)]
pub struct Streams {
    last: Vec<Option<Under>>,
    caller_last: Option<CallerUnder>,
    detached: BTreeSet<u32>,
    attached: BTreeSet<u32>,
    returned: BTreeSet<u32>,
    rerouted: BTreeSet<u32>,
    caller_gated: BTreeSet<u32>,
}

/// The waived findings of a run, by whom they charge or the stream's shape.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Waived {
    pub fork: u64,
    pub relay: u64,
    pub returned: u64,
    pub rerouted: u64,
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
    /// `attached` or not, a returned dialog where `returned`: a new stream
    /// when that differs from its last play, and the stream's shapes waived
    /// when it is not attached or returned.
    pub fn play(
        &mut self,
        h: &Harness,
        (fork, party): (usize, &str),
        player: &Player,
        (attached, returned): Under,
        said: (Vec<i16>, SocketAddr),
    ) -> JoinHandle<Sent> {
        if self.last.len() <= fork {
            self.last.resize(fork + 1, None);
        }
        let under = (attached, attached && returned);
        let last = self.last.get(fork).copied().flatten();
        let (play, ssrc) = played(player, last.is_some_and(|was| was != under), said);
        if let Some(slot) = self.last.get_mut(fork) {
            *slot = Some(under);
        }
        match under {
            (true, true) => {
                if self.returned.insert(ssrc) {
                    waive_returned(h, party, ssrc);
                }
            }
            (true, false) => {
                self.attached.insert(ssrc);
            }
            (false, _) => {
                if self.detached.insert(ssrc) {
                    waive(h, party, ssrc);
                }
            }
        }
        play
    }

    /// The caller, on `player`, plays `samples` to `to`, `under` what she
    /// plays: a new stream when that differs from her last play, its
    /// `media-direction` waived unless `Gated`.
    pub fn caller(
        &mut self,
        h: &Harness,
        player: &Player,
        under: CallerUnder,
        said: (Vec<i16>, SocketAddr),
    ) -> JoinHandle<Sent> {
        let restart = self.caller_last.is_some_and(|was| was != under);
        let (play, ssrc) = played(player, restart, said);
        self.caller_last = Some(under);
        match under {
            CallerUnder::Returned => {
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

    /// The streams waived never carry a packet played under another set.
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
    }

    /// The findings of `report` its waivers covered, by whom they charge or
    /// the stream's shape.
    pub fn waived(&self, report: &RunReport) -> Waived {
        let mut waived = Waived::default();
        for f in report.media_findings().iter().filter(|f| f.gates()) {
            let Some(ssrc) = f.ssrc.map(|s| s.get()) else { continue };
            let shape = (f.rule().token(), f.kind.name());
            if self.returned.contains(&ssrc) && shape.0 == RETURNED_RULE {
                waived.returned += 1;
            } else if self.rerouted.contains(&ssrc) && shape.0 == REROUTED_RULE {
                waived.rerouted += 1;
            } else if !self.detached.contains(&ssrc) {
                continue;
            } else if FORK_SHAPES.contains(&shape) {
                waived.fork += 1;
            } else if shape == RELAY_SHAPE {
                waived.relay += 1;
            }
        }
        waived
    }
}

/// The waivers of the stream `ssrc` of `party`, a fork not attached.
fn waive(h: &Harness, party: &str, ssrc: u32) {
    for (rule, kind) in FORK_SHAPES {
        let why = "the media rules hold no exchange of a fork that is not attached";
        h.waive(
            WaiverScope::rule(rule, why)
                .on_party(party)
                .of_kind(kind)
                .on_stream(ssrc)
                .conditional(),
        );
    }
    let (rule, kind) = RELAY_SHAPE;
    let why =
        "the media rules owe the forwarding of a fork that is not attached, which the relay drops";
    h.waive(
        WaiverScope::rule(rule, why).on_party(RELAY).of_kind(kind).on_stream(ssrc).conditional(),
    );
}

/// The waiver of the stream `ssrc` of `party`, played while a dialog the cap
/// dropped earlier is attached before the answer.
fn waive_returned(h: &Harness, party: &str, ssrc: u32) {
    let why = "a dialog the cap dropped comes back new to the core, its earlier P-Early-Media kept by the media rules";
    h.waive(WaiverScope::rule(RETURNED_RULE, why).on_party(party).on_stream(ssrc).conditional());
}

/// The waiver of the caller's stream `ssrc`, played from a re-route past an
/// attempt whose dialog's `P-Early-Media` narrowed her direction to the
/// answer.
fn waive_rerouted(h: &Harness, ssrc: u32) {
    let why = "at a re-route the caller is sent no 199 for the failed attempt's early dialogs, whose P-Early-Media the media rules keep";
    h.waive(WaiverScope::rule(REROUTED_RULE, why).on_party(CALLER).on_stream(ssrc).conditional());
}
