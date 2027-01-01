//! A property of a secured call's keys: re-INVITEs drawn from either party,
//! each at its address or another, under its key or a new one, flowing or
//! held, refused, cancelled, crossed by the other's or answered, the relay
//! slow or prompt at renewing. After
//! every step each side was last told what the test's own table holds of its
//! party, no key of the relay's was used again once left, and a renewal was
//! asked for each move taken and for nothing else. The last move of a case
//! may be crossed by a BYE as its key is renewed, or meet a relay that refuses, does not answer, grants past the bound or
//! repeats its keys: the call ends, the relay told nothing more. Each case is a full call, its session released, the RFC audit on.
//!
//! `RENEWAL_PROPERTY_SEED=n` runs case `n` alone; else the cases
//! `0..RENEWAL_PROPERTY_CASES` (default [`CASES`]) run in turn.

use std::collections::HashSet;

use b2bua::anchor::{AnchorSideId, MediaSecurity, SideSecurity};
use b2bua_harness::{Renewals, ToldSecurity};
use scenario_harness::{Agent, Dialog};

use crate::forked_property::Draw;
use crate::rekeyed::{answer_of, answered, ours, renewed, Says};
use crate::scene::HOP;
use crate::secured::{every_suite, key, keyed, line, plain, stated, under, Secured, GCM_256};

/// The cases one run draws by default.
const CASES: u64 = 64;

/// The most re-INVITEs a case draws before its end.
const STEPS: u64 = 8;

const SIDES: [AnchorSideId; 2] = [AnchorSideId::Caller, AnchorSideId::Callee];

/// One party as the test drives it, and what the relay is to hold of it.
#[derive(Clone)]
struct Party {
    side: AnchorSideId,
    version: u64,
    port: u16,
    /// Its key, on a secured side.
    key: Option<String>,
}

impl Party {
    fn new(side: AnchorSideId, secured: bool) -> Self {
        let (port, first) = if side == AnchorSideId::Caller { (49170, 0x10) } else { (5004, 0x80) };
        Self { side, version: 0, port, key: secured.then(|| key(GCM_256, first)) }
    }

    /// It describes itself anew, `direction` stated.
    fn says(&mut self, direction: &str) -> String {
        self.version += 1;
        let says = Says::plain(self.version).at(self.port).flowing(direction);
        let says = Says { key: self.key.as_deref(), ..says };
        says.sdp(self.side == AnchorSideId::Callee)
    }

    /// Under another key, `n` of the case's.
    fn rekeyed(&mut self, n: u8) {
        self.key = self.key.is_some().then(|| key(GCM_256, n));
    }

    /// The transport and lines a description toward it states.
    fn is_told(&self, secured: &Secured) -> (String, Vec<String>) {
        match self.key {
            Some(_) => under(&[line(1, GCM_256, &ours(secured, self.side))]),
            None => plain(),
        }
    }
}

/// Asserts what the relay was told of `parties` over the call's life.
fn holds(secured: &Secured, parties: &[Party; 2], moves: &[AnchorSideId], case: &str) {
    assert_eq!(renewed(secured), moves, "{case}: the renewals asked");
    assert_eq!(secured.port.refused(), Vec::<String>::new(), "{case}");
    let told = secured.port.stated();
    for party in parties {
        let of_side: Vec<_> = told.iter().filter(|told| told.side == party.side).collect();
        let last = of_side.last().expect("each side was told");
        assert_eq!(last.rtp.port(), party.port, "{case}: {:?}", party.side);
        let expected = match &party.key {
            Some(key) => keyed(key, &ours(secured, party.side)),
            None => ToldSecurity::Plain,
        };
        assert_eq!(last.security, expected, "{case}: {:?}", party.side);
        let (mut left, mut at) = (HashSet::new(), None);
        for told in of_side {
            let now = match &told.security {
                ToldSecurity::Keyed { ours, .. } => Some((ours.clone(), told.rtp)),
                _ => None,
            };
            if now != at {
                left.extend(at.take().map(|(ours, _): (String, _)| ours));
                at = now;
            }
            let again = at.as_ref().is_some_and(|(ours, _)| left.contains(ours));
            assert!(!again, "{case}: a key left is used again: {:?}", secured.port.stated());
        }
    }
}

/// `by`'s re-INVITE `offer` of a move the relay renews no key for, answered
/// by `to`: both parties are sent a BYE.
async fn fails(
    secured: &Secured,
    by: (&mut Dialog, &Agent),
    to: &Agent,
    (offer, answer): (&str, &str),
) {
    let mut reinvite = by.0.reinvite(Some(offer)).await;
    let mut asked = to.receive("INVITE").await;
    asked.respond(200, "OK").with_sdp(answer).await;
    let mut bye = to.receive("BYE").await;
    asked.respond(200, "OK").with_sdp(answer).await;
    to.receive("ACK").await;
    bye.respond(200, "OK").await;
    reinvite.expect(487).await;
    by.1.receive("BYE").await.respond(200, "OK").await;
    secured.anchored.scene.h.advance(HOP * 10).await;
}

/// `by`'s re-INVITE `offer`, cancelled as it reaches `to`.
async fn cancels(by: &mut Dialog, to: &Agent, offer: &str) {
    let mut reinvite = by.reinvite(Some(offer)).await;
    let mut asked = to.receive("INVITE").await;
    asked.respond(100, "Trying").await;
    reinvite.expect(100).await;
    let mut cancel = reinvite.cancel().await;
    cancel.expect(200).await;
    to.receive("CANCEL").await.respond(200, "OK").await;
    asked.respond(487, "Request Terminated").await;
    to.receive("ACK").await;
    reinvite.expect(487).await;
}

/// The re-INVITEs `offers` of both parties meet: each is refused 491 (RFC 3261
/// §14.1).
async fn cross(dialogs: &mut [Dialog; 2], agents: [&Agent; 2], offers: [&str; 2]) {
    let [hers, his] = dialogs;
    let mut hers = hers.reinvite(Some(offers[0])).await;
    let mut his = his.reinvite(Some(offers[1])).await;
    agents[1].receive("INVITE").await.respond(491, "Request Pending").await;
    his.expect(491).await;
    agents[1].receive("ACK").await;
    hers.expect(491).await;
}

/// `by`'s re-INVITE `offer` of a move, answered by `to`, its BYE sent while the
/// relay renews its key.
async fn ends(secured: &Secured, by: &mut Dialog, to: &Agent, (offer, answer): (&str, &str)) {
    let h = &secured.anchored.scene.h;
    secured.port.answer_renewals(Renewals::GrantedAfter(HOP));
    let mut reinvite = by.reinvite(Some(offer)).await;
    to.receive("INVITE").await.respond(200, "OK").with_sdp(answer).await;
    h.advance(HOP / 2).await;
    let invited = by.local_cseq();
    let mut bye = by.bye().await;
    reinvite.expect(200).await;
    by.ack_for(invited, None).await;
    bye.expect(200).await;
    to.receive("ACK").await;
    to.receive("BYE").await.respond(200, "OK").await;
    h.advance(HOP * 2).await;
}

async fn run(seed: u64) {
    let mut draw = Draw::seeded(seed);
    let case = format!("secured-renewal-{seed}");
    let secures = [draw.chance(2, 3), draw.chance(1, 2)];
    let secures = if secures == [false; 2] { [true; 2] } else { secures };
    let [caller, callee] =
        secures.map(|secured| if secured { every_suite() } else { SideSecurity::Plain });
    let secured = Secured::new(&case, MediaSecurity { caller, callee }).await;
    let scene = &secured.anchored.scene;
    let mut parties = [0, 1].map(|n| Party::new(SIDES[n], secures[n]));
    let keys = parties.clone().map(|party| party.key);
    let (alices, bobs) = answered(&secured, keys[0].as_deref(), keys[1].as_deref()).await;
    let (mut dialogs, agents) = ([alices, bobs], [&scene.alice, &scene.bob]);
    let mut moves = Vec::new();
    holds(&secured, &parties, &moves, &case);

    let steps = 1 + draw.below(STEPS);
    for step in 0..steps {
        let step = u8::try_from(step).expect("few steps");
        let by = usize::from(draw.chance(1, 2));
        let to = 1 - by;
        let before = parties.clone();
        if draw.chance(1, 2) {
            let home = [49170, 5004][by];
            parties[by].port = home + 2 * u16::try_from(draw.below(3)).expect("a few ports");
        }
        if draw.chance(1, 2) {
            parties[by].rekeyed(0x11 + 2 * step);
        }
        let (direction, reverse) = match draw.below(4) {
            0 => ("sendonly", "recvonly"),
            1 => ("inactive", "inactive"),
            _ => ("sendrecv", "sendrecv"),
        };
        let offer = parties[by].says(direction);
        if draw.chance(1, 5) {
            let how = if draw.chance(1, 2) {
                cancels(&mut dialogs[by], agents[to], &offer).await;
                "cancelled"
            } else {
                parties[to].port += 2;
                let met = parties[to].says("sendrecv");
                let offers = if by == 0 { [&offer, &met] } else { [&met, &offer] };
                cross(&mut dialogs, agents, offers.map(String::as_str)).await;
                "crossed"
            };
            scene.h.advance(HOP).await;
            for (party, before) in parties.iter_mut().zip(before) {
                *party = Party { version: party.version, ..before };
            }
            holds(&secured, &parties, &moves, &format!("{case}/{step}: {how}"));
            continue;
        }
        if draw.chance(1, 4) {
            let mut reinvite = dialogs[by].reinvite(Some(&offer)).await;
            agents[to].receive("INVITE").await.respond(488, "Not Acceptable Here").await;
            agents[to].receive("ACK").await;
            reinvite.expect(488).await;
            scene.h.advance(HOP).await;
            let version = parties[by].version;
            parties[by] = Party { version, ..before[by].clone() };
            holds(&secured, &parties, &moves, &format!("{case}/{step}: refused"));
            continue;
        }
        if draw.chance(1, 4) {
            parties[to].rekeyed(0x81 + 2 * step);
        }
        let answer = parties[to].says(reverse);
        let moved = parties[by].key.is_some() && parties[by].port != before[by].port;
        if moved && draw.chance(1, 6) {
            let told = secured.port.stated();
            let how = match draw.below(4) {
                0 => Renewals::Refused,
                1 => Renewals::Unanswered,
                2 => Renewals::GrantedAfter(HOP * 10),
                _ => Renewals::Repeated,
            };
            secured.port.answer_renewals(how);
            let by_party = (&mut dialogs[by], agents[by]);
            fails(&secured, by_party, agents[to], (&offer, &answer)).await;
            assert_eq!(secured.port.stated(), told, "{case}/{step}: told once it failed");
            assert_eq!(secured.anchored.sessions().await, 0, "{case}/{step}");
            secured.finish().await;
            return;
        }
        if moved && draw.chance(1, 6) {
            ends(&secured, &mut dialogs[by], agents[to], (&offer, &answer)).await;
            moves.push(SIDES[by]);
            assert_eq!(renewed(&secured), moves, "{case}/{step}: ended");
            assert_eq!(secured.anchored.sessions().await, 0, "{case}/{step}: ended");
            secured.finish().await;
            return;
        }
        let slow = Renewals::GrantedAfter(HOP / 2);
        secured.port.answer_renewals(if draw.chance(1, 2) { slow } else { Renewals::Granted });
        moves.extend(moved.then_some(SIDES[by]));
        let before = secured.port.stated().len();
        let mut reinvite = dialogs[by].reinvite(Some(&offer)).await;
        let mut asked = agents[to].receive("INVITE").await;
        assert_eq!(stated(asked.request().body()), parties[to].is_told(&secured), "{case}/{step}");
        asked.respond(200, "OK").with_sdp(&answer).await;
        let given = answer_of(&reinvite.expect(200).await);
        assert_eq!(given, (200, parties[by].is_told(&secured)), "{case}/{step}: the answer");
        dialogs[by].ack(None).await;
        agents[to].receive("ACK").await;
        scene.h.advance(HOP).await;
        let first = secured.port.stated().get(before).map(|told| told.side);
        assert!(!moved || first == Some(SIDES[by]), "{case}/{step}: the renewed side first");
        holds(&secured, &parties, &moves, &format!("{case}/{step}"));
    }
    scene.hangup(&mut dialogs[0]).await;
    secured.finish().await;
}

fn asked(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|n| n.parse().expect("a number"))
}

#[tokio::test(start_paused = true)]
async fn no_key_is_used_again_and_each_side_is_told_as_agreed() {
    if let Some(seed) = asked("RENEWAL_PROPERTY_SEED") {
        return run(seed).await;
    }
    for seed in 0..asked("RENEWAL_PROPERTY_CASES").unwrap_or(CASES) {
        run(seed).await;
    }
}
