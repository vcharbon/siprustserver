//! The streams the property's forks play. A fork plays a new stream (a new
//! SSRC, RFC 3550 §8) each time it goes from attached to not attached or
//! back, so its packets sent while it is not attached, before the answer,
//! carry SSRCs of their own. Those streams alone are waived, for two shapes
//! of the media rules on a fork that is not attached: the rules hold no
//! exchange of that fork's own answer, so its packets are charged to it
//! `before` an exchange or `unstated`; and the rules owe the forwarding of
//! whatever reaches the relay's port, so the relay that drops them is
//! charged `not-forwarded`. Every stream played while attached or after the
//! answer stays gated, and the two sets of streams never meet.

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

/// The relay's party name.
const RELAY: &str = "relay";

/// Whether a fork's last play was attached, and the SSRCs of every stream
/// played while not attached and while attached.
#[derive(Debug, Default)]
pub struct Streams {
    last: Vec<Option<bool>>,
    detached: BTreeSet<u32>,
    attached: BTreeSet<u32>,
}

/// The waived findings of a run, by whom they charge.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Waived {
    pub fork: u64,
    pub relay: u64,
}

impl Streams {
    /// Fork `fork`, the party `party` on `player`, plays `samples` to `to`,
    /// `attached` or not: a new stream when that differs from its last
    /// play, and the stream's shapes waived when it is not attached.
    pub fn play(
        &mut self,
        h: &Harness,
        (fork, party): (usize, &str),
        player: &Player,
        attached: bool,
        (samples, to): (Vec<i16>, SocketAddr),
    ) -> JoinHandle<Sent> {
        if self.last.len() <= fork {
            self.last.resize(fork + 1, None);
        }
        let before = player.ssrc();
        let last = self.last.get(fork).copied().flatten();
        let restart = last.is_some_and(|was| was != attached);
        let script = match restart {
            true => Script::new().then(Verb::Restart).then(Verb::Say(samples)),
            false => Script::say(samples),
        };
        let play = player.play(script, to);
        let ssrc = player.ssrc();
        assert_eq!(restart, ssrc != before, "a fork's stream restarts at a change of attachment");
        if let Some(slot) = self.last.get_mut(fork) {
            *slot = Some(attached);
        }
        match attached {
            true => {
                self.attached.insert(ssrc);
            }
            false => {
                if self.detached.insert(ssrc) {
                    waive(h, party, ssrc);
                }
            }
        }
        play
    }

    /// The streams played while not attached never carry a packet played
    /// while attached or after the answer.
    pub fn assert_apart(&self) {
        assert!(
            self.detached.is_disjoint(&self.attached),
            "a waived stream is also played attached: {:?} {:?}",
            self.detached,
            self.attached
        );
    }

    /// The findings of `report` its waivers covered, by whom they charge.
    pub fn waived(&self, report: &RunReport) -> Waived {
        let mut waived = Waived::default();
        for f in report.media_findings().iter().filter(|f| f.gates()) {
            if !f.ssrc.is_some_and(|s| self.detached.contains(&s.get())) {
                continue;
            }
            let shape = (f.rule().token(), f.kind.name());
            if FORK_SHAPES.contains(&shape) {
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
