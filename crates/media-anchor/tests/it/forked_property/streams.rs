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
//! own, attached or not, and on those streams alone the `media-direction`
//! rule is waived.
//!
//! The caller, who cannot tell which early dialog is attached, is charged
//! `media-direction` before the answer only where no live early dialog of
//! her leg lets her send (ADR-0072 §4): neither a returned dialog's earlier
//! `P-Early-Media` nor, at a re-route, a failed attempt's dialog the caller
//! was sent no 199 for charges her while another dialog lets her. None of
//! her streams is waived for either.
//!
//! The caller plays a new stream at each change of the dialog attached and
//! at the answer, so each of her streams before the answer reaches one early
//! dialog: her stream toward one dialog skips nothing another took.
//!
//! Every other stream, and every stream after the answer, stays gated; the
//! sets of streams never meet.
//!
//! The players' own records judge the relay apart from the media rules,
//! which read the caller's leg from its own signalling alone (ADR-0072's
//! appendix, Limits): the caller hears no stream a fork played while not
//! attached, and every packet of each stream a fork played while attached,
//! which the table lets cross; a fork hears no stream of the caller's but
//! those she played toward its own address.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use media_harness::player::{Heard, Player, Script, Sent, Verb};
use scenario_harness::{Harness, RunReport, WaiverScope};
use tokio::task::JoinHandle;

/// The rule waived on a stream a dialog the cap dropped earlier plays before
/// the answer.
const RETURNED_RULE: &str = "media-direction";

/// What a fork's stream is played under: `attached`, and `returned`, a
/// dialog the cap dropped earlier, before the answer.
type Under = (bool, bool);

/// Where the caller's stream goes: the callee side's address and whether
/// the call is answered.
pub type Toward = (SocketAddr, bool);

/// Each party's last play, by the player's index (the caller's apart), and
/// the SSRCs of every stream played while not attached, while attached, by
/// a returned dialog, by the caller, and by the caller before the answer
/// and after it. Apart from those sets: every fork stream played while not
/// attached, returned or not (`aside`), every one played while attached
/// (`owed`), each caller's stream with the callee side's address she played
/// it toward, and the packets each stream sent.
#[derive(Debug, Default)]
pub struct Streams {
    last: Vec<Option<Under>>,
    caller_last: Option<Toward>,
    detached: BTreeSet<u32>,
    attached: BTreeSet<u32>,
    returned: BTreeSet<u32>,
    caller: BTreeSet<u32>,
    caller_early: BTreeSet<u32>,
    caller_answered: BTreeSet<u32>,
    aside: BTreeSet<u32>,
    owed: BTreeSet<u32>,
    toward: BTreeMap<u32, SocketAddr>,
    sent: BTreeMap<u32, u64>,
}

/// A play under way, and the SSRC of its stream.
pub type Play = (JoinHandle<Sent>, u32);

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
    ) -> Play {
        if self.last.len() <= fork {
            self.last.resize(fork + 1, None);
        }
        let last = self.last.get(fork).copied().flatten();
        let (play, ssrc) = played(player, last.is_some_and(|was| was != under), said);
        if let Some(slot) = self.last.get_mut(fork) {
            *slot = Some(under);
        }
        match under.0 {
            true => self.owed.insert(ssrc),
            false => self.aside.insert(ssrc),
        };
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
        (play, ssrc)
    }

    /// The caller, on `player`, plays `samples` to `to`, `toward` the callee
    /// side's address, answered or not: a new stream when it differs from
    /// her last play.
    pub fn caller(
        &mut self,
        player: &Player,
        toward: Toward,
        said: (Vec<i16>, SocketAddr),
    ) -> Play {
        let restart = self.caller_last.is_some_and(|was| was != toward);
        let (play, ssrc) = played(player, restart, said);
        self.caller_last = Some(toward);
        self.caller.insert(ssrc);
        self.toward.insert(ssrc, toward.0);
        match toward.1 {
            true => self.caller_answered.insert(ssrc),
            false => self.caller_early.insert(ssrc),
        };
        (play, ssrc)
    }

    /// The stream `ssrc` sent `sent` in one more play.
    pub fn sent(&mut self, ssrc: u32, sent: Sent) {
        *self.sent.entry(ssrc).or_default() += sent.packets;
    }

    /// What the players heard against what was played: the caller, as
    /// `alice`, no stream a fork played while not attached and every packet
    /// of each it played while attached; each fork's player, as its address
    /// and what it heard in `forks`, no stream of the caller's she played
    /// toward another address; no player more sources than it keeps.
    pub fn assert_heard(&self, alice: &Heard, forks: &[(SocketAddr, Heard)]) {
        assert_eq!(alice.refused_sources, 0, "the caller heard more sources than she keeps");
        for (at, h) in forks {
            assert_eq!(h.refused_sources, 0, "the fork at {at} heard more sources than it keeps");
        }
        let heard = |h: &Heard| -> BTreeMap<u32, u64> {
            h.streams.iter().map(|s| (s.ssrc.get(), s.packets)).collect()
        };
        let by_alice = heard(alice);
        for (ssrc, packets) in &by_alice {
            assert!(
                !self.aside.contains(ssrc),
                "the caller heard a stream of a fork not attached: SSRC {ssrc:#x}, {packets} packets"
            );
        }
        for ssrc in &self.owed {
            let (got, sent) = (by_alice.get(ssrc).copied(), self.sent.get(ssrc).copied());
            assert_eq!(
                got.unwrap_or_default(),
                sent.unwrap_or_default(),
                "the caller heard of an attached fork's stream SSRC {ssrc:#x} other than it sent"
            );
        }
        for (at, by_fork) in forks {
            for ssrc in heard(by_fork).keys() {
                let toward = self.toward.get(ssrc);
                assert!(
                    toward.is_none_or(|toward| toward == at),
                    "a fork heard the caller's stream played toward {toward:?}: the fork at {at}, \
                     SSRC {ssrc:#x}"
                );
            }
        }
    }

    /// The streams waived never carry a packet played under another set, and
    /// the caller's before the answer none after it.
    pub fn assert_apart(&self) {
        let sets = [&self.detached, &self.attached, &self.returned, &self.caller];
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

    /// The gating findings of `report` the returned dialogs' waivers covered.
    pub fn waived(&self, report: &RunReport) -> u64 {
        let gating = report.media_findings().iter().filter(|f| f.gates());
        let waived = gating.filter(|f| {
            f.ssrc.is_some_and(|s| self.returned.contains(&s.get()))
                && f.rule().token() == RETURNED_RULE
        });
        u64::try_from(waived.count()).unwrap_or(u64::MAX)
    }
}

/// The waiver of the stream `ssrc` of `party`, a dialog the cap dropped
/// earlier, played before the answer.
fn waive_returned(h: &Harness, party: &str, ssrc: u32) {
    let why = "a dialog the cap dropped comes back new to the core, its earlier P-Early-Media kept by the media rules";
    h.waive(WaiverScope::rule(RETURNED_RULE, why).on_party(party).on_stream(ssrc).conditional());
}
