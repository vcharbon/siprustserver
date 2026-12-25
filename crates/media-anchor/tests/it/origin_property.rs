//! A property of the session each dialog of a call carries (RFC 3264 §8,
//! RFC 4566 §5.2): drawn calls, anchored on the relay or plain, whose
//! parties change their own `o=` line as they go (a username, an address, an
//! address type, a sess-id; under an owned origin also a version that strays
//! or that no reader accepts). Each call is an INVITE with an offer, a
//! re-route to a second callee leg or none and unreliable 183 previews, or an
//! offerless INVITE whose offer comes in a reliable 183 its PRACK answers
//! (RFC 3262); the 2xx, then re-INVITEs each way, an UPDATE, a hold and its
//! resume, an offerless re-INVITE each way, a refused re-offer with and
//! without the refuser's capabilities, and glare (RFC 3261 §14.1), in a drawn
//! order, a hold and its resume last, and the BYE. The test reads every
//! description the B2BUA sends each party and holds it to the last one that
//! party received on the same dialog: one identity a dialog, the version one
//! up on a changed description and one up or the same on an unchanged one; a
//! failure final's capabilities state the dialog's current origin. Each case
//! runs a full call, terminated and reaped, the RFC audit on; a party's own
//! deviation is waived on that party alone.
//!
//! `ORIGIN_PROPERTY_SEED=n` runs case `n` alone; else the cases
//! `0..ORIGIN_PROPERTY_CASES` (default [`CASES`]) run in turn.

pub mod model;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use b2bua::config::{LegOrigin, OriginAddress, OwnedOrigin};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut, B2buaSutBuilder};
use scenario_harness::{Dialog, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::RSeq;
use sip_message::{SipRequest, SipResponse};

use crate::scene::{Anchored, RELAY_IP};
use model::{Draw, Ledger, Mutation, Owned, Party, Versions};

/// The cases one run draws by default.
const CASES: u64 = 24;

/// The most in-dialog steps a case draws.
const STEPS: u64 = 6;

/// The rule a party that changes its own `o=` line breaks on its own leg.
const ORIGIN_RULE: &str = "sdp-origin-continuity";

/// The rule a reliable provisional to an INVITE that asked for none breaks
/// (RFC 3262 §3).
const UNASKED_RELIABLE: &str = "reliable-needs-client-opt-in";

/// What the B2BUA states of the origin on a leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The stack's default: each description states its author's origin,
    /// restated under the session the dialog carries.
    Authored,
    /// The policy: the origin on every leg is the B2BUA's own, its address
    /// taken as stated.
    Owned(OriginAddress),
}

impl Mode {
    /// Whether a party's version may also stray from its own description.
    fn versions_drawn(self) -> bool {
        matches!(self, Self::Owned(_))
    }

    fn versions(self) -> Versions {
        match self {
            Self::Authored => Versions::Rfc,
            Self::Owned(_) => Versions::Exact,
        }
    }

    /// The origin the B2BUA owns on each leg of `s`, anchored or not.
    fn owned(self, s: &B2buaScene, anchored: bool) -> Option<Owned> {
        let Self::Owned(address) = self else { return None };
        let address = match (address, anchored) {
            (OriginAddress::Media, true) => RELAY_IP.to_string(),
            _ => s.b2bua.addr.ip().to_string(),
        };
        let foreign_ids = (0..64)
            .flat_map(|k| [2890844526 + 1000 * k, 2808844564 + 1000 * k, 2808845564 + 1000 * k])
            .collect();
        Some(Owned { user: "-".into(), address, foreign_ids })
    }

    fn builder(self, bob_port: u16, reroute: Arc<AtomicBool>) -> B2buaSutBuilder {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(consulted(bob_port)))
            .on_failure(move |_| match reroute.swap(false, Ordering::SeqCst) {
                true => CallTreatment::Route(consulted(bob_port)),
                false => CallTreatment::Relay { label: None },
            })
            .build();
        let builder = B2buaSut::builder(Arc::new(engine));
        match self {
            Self::Authored => builder,
            Self::Owned(address) => builder.tune(move |c| {
                c.leg_origin = LegOrigin::Owned(OwnedOrigin { address, ..OwnedOrigin::default() })
            }),
        }
    }
}

/// A route to bob at `bob_port` whose failure is consulted.
fn consulted(bob_port: u16) -> RouteDecision {
    RouteDecision { callback_context: Some("origin".into()), ..route_to("127.0.0.1", bob_port) }
}

/// The scene of one case: anchored on the relay, or plain.
enum Stage {
    Anchored(Box<Anchored>),
    Plain(Box<B2buaScene>),
}

impl Stage {
    async fn new(name: &str, anchored: bool, mode: Mode, reroute: Arc<AtomicBool>) -> Self {
        let build = move |bob_port| mode.builder(bob_port, reroute);
        match anchored {
            true => Self::Anchored(Box::new(Anchored::with(name, 8, build).await)),
            false => Self::Plain(Box::new(B2buaScene::with_b2bua(name, build).await)),
        }
    }

    fn scene(&self) -> &B2buaScene {
        match self {
            Self::Anchored(a) => &a.scene,
            Self::Plain(s) => s,
        }
    }

    /// Waive [`ORIGIN_RULE`] on each of `deviating`, the parties that broke
    /// it on purpose, and, where it fires, on each of `unread`, the parties
    /// that wrote a line the audit does not read; [`UNASKED_RELIABLE`] on bob
    /// where `unasked` (his reliable 183 to an INVITE that asked for none);
    /// then finish the scene.
    async fn finish(self, deviating: &[&str], unread: &[&str], unasked: bool) {
        let s = self.scene();
        let why = "the party changes its own o= line on purpose";
        for party in deviating {
            s.h.waive(WaiverScope::rule(ORIGIN_RULE, why).on_party(*party));
        }
        let why = "the party wrote a version no reader accepts, which the audit does not read";
        for party in unread.iter().filter(|p| !deviating.contains(p)) {
            s.h.waive(WaiverScope::rule(ORIGIN_RULE, why).on_party(*party).conditional());
        }
        let mut findings: Vec<(&str, SocketAddr)> = deviating
            .iter()
            .chain(unread)
            .map(|p| (ORIGIN_RULE, if *p == "alice" { s.alice.addr() } else { s.bob.addr() }))
            .collect();
        if unasked {
            let why = "bob sends a reliable provisional the INVITE did not ask for";
            s.h.waive(WaiverScope::rule(UNASKED_RELIABLE, why).on_party("bob"));
            findings.push((UNASKED_RELIABLE, s.bob.addr()));
        }
        match self {
            Self::Anchored(a) => drop(a.finish_with_peer_finding(&findings).await),
            Self::Plain(s) => drop((*s).finish().await),
        }
    }
}

/// The ledger of a case and how it judges.
struct Judge {
    ledger: Ledger,
    versions: Versions,
    owned: Option<Owned>,
}

impl Judge {
    fn new(s: &B2buaScene, anchored: bool, mode: Mode) -> Self {
        Self {
            ledger: Ledger::default(),
            versions: mode.versions(),
            owned: mode.owned(s, anchored),
        }
    }

    fn sent_alice(&mut self, tag: Option<&str>, body: &[u8]) {
        let dialog = tag.expect("the B2BUA's tag on alice's dialog").to_string();
        self.ledger.received("alice", &dialog, body, self.versions, self.owned.as_ref());
    }

    /// A response the B2BUA sent alice: its dialog is the B2BUA's To tag.
    fn alice_response(&mut self, resp: &SipResponse) {
        self.sent_alice(resp.to().tag(), resp.body());
    }

    /// A request the B2BUA sent alice: its dialog is the B2BUA's From tag.
    fn alice_request(&mut self, req: &SipRequest) {
        self.sent_alice(req.from().tag(), req.body());
    }

    /// A failure final the B2BUA sent alice: its body outside any exchange.
    fn alice_outside(&mut self, resp: &SipResponse) {
        let dialog = resp.to().tag().expect("the B2BUA's tag on alice's dialog").to_string();
        self.ledger.outside("alice", &dialog, resp.body(), self.owned.as_ref());
    }

    /// A message the B2BUA sent bob on the leg of `call_id`.
    fn sent_bob(&mut self, call_id: &str, body: &[u8]) {
        self.ledger.received("bob", call_id, body, self.versions, self.owned.as_ref());
    }
}

/// One in-dialog step of a case.
#[derive(Clone, Copy, Debug)]
enum Step {
    AliceReoffers,
    BobReoffers,
    AliceUpdates,
    HoldAndResume,
    Offerless,
    BobOfferless,
    Refused,
    RefusedWithCapabilities,
    Glare,
}

impl Step {
    fn drawn(d: &mut Draw) -> Self {
        match d.below(9) {
            0 => Self::AliceReoffers,
            1 => Self::BobReoffers,
            2 => Self::AliceUpdates,
            3 => Self::HoldAndResume,
            4 => Self::Offerless,
            5 => Self::BobOfferless,
            6 => Self::Refused,
            7 => Self::RefusedWithCapabilities,
            _ => Self::Glare,
        }
    }
}

/// The parties' sessions and the draw that moves them.
struct Writers {
    draw: Draw,
    alice: Party,
    bob: Party,
    versions: bool,
}

impl Writers {
    fn alice(&mut self, direction: &str) -> String {
        let (moves, mutation) = (self.draw.chance(1, 2), self.draw.mutation(self.versions));
        self.alice.describe(moves, direction, mutation)
    }

    fn bob(&mut self, direction: &str) -> String {
        let (moves, mutation) = (self.draw.chance(1, 2), self.draw.mutation(self.versions));
        self.bob.describe(moves, direction, mutation)
    }
}

/// Alice's re-INVITE offering in `offered`, bob answering in `answered`.
async fn alice_reoffers(
    s: &B2buaScene,
    (a, w, j): (&mut Dialog, &mut Writers, &mut Judge),
    (offered, answered): (&str, &str),
) {
    let offer = w.alice(offered);
    let mut reinvite = a.reinvite(Some(&offer)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
    let answer = w.bob(answered);
    at_bob.respond(200, "OK").with_sdp(&answer).await;
    let ok = reinvite.expect(200).await;
    j.alice_response(&ok);
    a.ack(None).await;
    s.bob.receive("ACK").await;
}

/// One in-dialog step, alice on `a`, bob on `b`.
async fn step(
    s: &B2buaScene,
    (a, b): (&mut Dialog, &mut Dialog),
    (w, j): (&mut Writers, &mut Judge),
    step: Step,
) {
    match step {
        Step::AliceReoffers => alice_reoffers(s, (a, w, j), ("sendrecv", "sendrecv")).await,
        Step::HoldAndResume => {
            alice_reoffers(s, (&mut *a, &mut *w, &mut *j), ("sendonly", "recvonly")).await;
            alice_reoffers(s, (a, w, j), ("sendrecv", "sendrecv")).await;
        }
        Step::BobReoffers => {
            let offer = w.bob("sendrecv");
            let mut reinvite = b.reinvite(Some(&offer)).await;
            let mut at_alice = s.alice.receive("INVITE").await;
            j.alice_request(at_alice.request());
            let answer = w.alice("sendrecv");
            at_alice.respond(200, "OK").with_sdp(&answer).await;
            let ok = reinvite.expect(200).await;
            j.sent_bob(ok.call_id().as_str(), ok.body());
            b.ack(None).await;
            s.alice.receive("ACK").await;
        }
        Step::AliceUpdates => {
            let offer = w.alice("sendrecv");
            let mut update = a.request(InDialogMethod::Update, Some(&offer)).await;
            let mut at_bob = s.bob.receive("UPDATE").await;
            j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
            let answer = w.bob("sendrecv");
            at_bob.respond(200, "OK").with_sdp(&answer).await;
            let ok = update.expect(200).await;
            j.alice_response(&ok);
        }
        Step::Offerless => {
            let mut reinvite = a.reinvite(None).await;
            let mut at_bob = s.bob.receive("INVITE").await;
            let offer = w.bob("sendrecv");
            at_bob.respond(200, "OK").with_sdp(&offer).await;
            let ok = reinvite.expect(200).await;
            j.alice_response(&ok);
            let answer = w.alice("sendrecv");
            a.ack(Some(&answer)).await;
            let ack = s.bob.receive("ACK").await;
            j.sent_bob(ack.request().call_id().as_str(), ack.request().body());
        }
        Step::BobOfferless => {
            let mut reinvite = b.reinvite(None).await;
            let mut at_alice = s.alice.receive("INVITE").await;
            let offer = w.alice("sendrecv");
            at_alice.respond(200, "OK").with_sdp(&offer).await;
            let ok = reinvite.expect(200).await;
            j.sent_bob(ok.call_id().as_str(), ok.body());
            let answer = w.bob("sendrecv");
            b.ack(Some(&answer)).await;
            let ack = s.alice.receive("ACK").await;
            j.alice_request(ack.request());
        }
        Step::Refused | Step::RefusedWithCapabilities => {
            let offer = w.alice("sendrecv");
            let mut reinvite = a.reinvite(Some(&offer)).await;
            let mut at_bob = s.bob.receive("INVITE").await;
            j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
            let refusal = at_bob.respond(488, "Not Acceptable Here");
            match step {
                Step::Refused => refusal.await,
                _ => refusal.with_sdp(&w.bob.capabilities()).await,
            }
            s.bob.receive("ACK").await;
            let refused = reinvite.expect(488).await;
            j.alice_outside(&refused);
        }
        Step::Glare => {
            let offer = w.alice("sendrecv");
            let mut alices = a.reinvite(Some(&offer)).await;
            let mut at_bob = s.bob.receive("INVITE").await;
            j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
            let crossing = w.bob("sendrecv");
            let mut bobs = b.reinvite(Some(&crossing)).await;
            bobs.expect(491).await;
            at_bob.respond(491, "Request Pending").await;
            s.bob.receive("ACK").await;
            alices.expect(491).await;
            let mut retried = b.reinvite(Some(&crossing)).await;
            let mut at_alice = s.alice.receive("INVITE").await;
            j.alice_request(at_alice.request());
            let answer = w.alice("sendrecv");
            at_alice.respond(200, "OK").with_sdp(&answer).await;
            let ok = retried.expect(200).await;
            j.sent_bob(ok.call_id().as_str(), ok.body());
            b.ack(None).await;
            s.alice.receive("ACK").await;
        }
    }
}

/// Case `seed` under `mode`; the descriptions judged that changed and that
/// did not.
async fn run_case(seed: u64, mode: Mode) -> (usize, usize) {
    let mut draw = Draw(seed);
    let anchored = draw.chance(1, 2);
    let rerouted = draw.chance(1, 3);
    let stack_pracks = mode != Mode::Authored;
    let offerless = (!rerouted && draw.chance(1, 3)).then(|| !stack_pracks || draw.chance(1, 2));
    let reroute = Arc::new(AtomicBool::new(false));
    let name = format!("origin-property-{seed}");
    let stage = Stage::new(&name, anchored, mode, reroute.clone()).await;
    let s = stage.scene();
    let mut w = Writers {
        draw,
        alice: Party::new("alice", 2890844526, "192.0.2.10", 49170),
        bob: Party::new("bob", 2808844564, "198.51.100.20", 5004),
        versions: mode.versions_drawn(),
    };
    let mut j = Judge::new(s, anchored, mode);
    let mut first_bob = Party::new("bob", 2808844564, "198.51.100.20", 5004);
    let case = Case { seed, mode, anchored, rerouted, offerless };

    if let Some(alice_asks) = offerless {
        let dialogs = offerless_opening(s, (&mut w, &mut j), alice_asks).await;
        return finish_case(stage, dialogs, (w, j), first_bob, case).await;
    }
    let offer = w.alice.describe(false, "sendrecv", Mutation::None);
    let mut call = s.alice.invite(&s.bob).with_sdp(&offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    j.sent_bob(uas.request().call_id().as_str(), uas.request().body());
    if rerouted {
        if w.draw.chance(1, 2) {
            let preview = w.bob("sendrecv");
            uas.respond(183, "Session Progress").with_sdp(&preview).await;
            j.alice_response(&call.expect(183).await);
        }
        reroute.store(true, Ordering::SeqCst);
        uas.respond(486, "Busy Here").await;
        s.bob.receive("ACK").await;
        uas = s.bob.receive("INVITE").await;
        j.sent_bob(uas.request().call_id().as_str(), uas.request().body());
        first_bob =
            std::mem::replace(&mut w.bob, Party::new("bob", 2808845564, "198.51.100.21", 5006));
    }
    for _ in 0..w.draw.below(3) {
        let preview = w.bob("sendrecv");
        uas.respond(183, "Session Progress").with_sdp(&preview).await;
        j.alice_response(&call.expect(183).await);
    }
    let answer = w.bob("sendrecv");
    uas.respond(200, "OK").with_sdp(&answer).await;
    j.alice_response(&call.expect(200).await);
    let a = call.ack().await;
    s.bob.receive("ACK").await;
    finish_case(stage, (a, uas.dialog()), (w, j), first_bob, case).await
}

/// What a case drew before its steps.
#[derive(Clone, Copy)]
struct Case {
    seed: u64,
    mode: Mode,
    anchored: bool,
    rerouted: bool,
    /// An offerless INVITE, and whether it asks for reliable provisionals.
    offerless: Option<bool>,
}

/// alice's offerless INVITE: bob offers in a reliable 183; alice's dialog
/// and bob's. Where `alice_asks` her INVITE asks for reliable provisionals
/// (RFC 3262 §3), she answers in her PRACK (§5) and bob's 200 says no more;
/// else bob's reliable 183 is his own deviation, the B2BUA PRACKs it
/// itself with an answer of its own composing that rejects every stream
/// (RFC 3264 §6), and alice answers bob's offer, which the 200 repeats, in
/// her ACK.
async fn offerless_opening(
    s: &B2buaScene,
    (w, j): (&mut Writers, &mut Judge),
    alice_asks: bool,
) -> (Dialog, Dialog) {
    let invite = s.alice.invite(&s.bob);
    let invite = if alice_asks { invite.with_header("Supported", "100rel") } else { invite };
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let offer = w.bob.describe(false, "sendrecv", Mutation::None);
    uas.respond(183, "Session Progress").reliable(1).with_sdp(&offer).await;
    if !alice_asks {
        j.alice_response(&call.expect(183).await);
        let mut at_bob = s.bob.receive("PRACK").await;
        j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
        at_bob.respond(200, "OK").await;
        uas.respond(200, "OK").with_sdp(&offer).await;
        j.alice_response(&call.expect(200).await);
        let answer = w.alice.describe(false, "sendrecv", Mutation::None);
        let a = call.ack_with(Some(&answer)).await;
        let ack = s.bob.receive("ACK").await;
        j.sent_bob(ack.request().call_id().as_str(), ack.request().body());
        return (a, uas.dialog());
    }
    let reliable = call.expect(183).await;
    j.alice_response(&reliable);
    let tag = reliable.to().tag().expect("the B2BUA's tag on alice's dialog").to_string();
    let rseq = reliable.header::<RSeq>().expect("an RSeq").expect("a readable RSeq").value();
    let answer = w.alice.describe(false, "sendrecv", Mutation::None);
    let rack = format!("{rseq} {} INVITE", scenario_harness::Party::Caller.first_cseq());
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&tag)
        .with_rack(&rack)
        .with_sdp(&answer)
        .send()
        .await;
    let mut at_bob = s.bob.receive("PRACK").await;
    j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
    at_bob.respond(200, "OK").await;
    prack.expect(200).await;
    uas.respond(200, "OK").await;
    j.alice_response(&call.expect(200).await);
    let a = call.ack().await;
    s.bob.receive("ACK").await;
    (a, uas.dialog())
}

/// The drawn steps of a case on alice's dialog `a` and bob's `b`, a hold and
/// its resume last (a change the far party sees, anchored or not), then the
/// BYE and the scene's end; the descriptions judged that changed and that
/// did not.
async fn finish_case(
    stage: Stage,
    (mut a, mut b): (Dialog, Dialog),
    (mut w, mut j): (Writers, Judge),
    first_bob: Party,
    case: Case,
) -> (usize, usize) {
    let s = stage.scene();
    let mut steps = Vec::new();
    for _ in 0..1 + w.draw.below(STEPS) {
        steps.push(Step::drawn(&mut w.draw));
    }
    steps.push(Step::HoldAndResume);
    for &drawn in &steps {
        step(s, (&mut a, &mut b), (&mut w, &mut j), drawn).await;
    }
    s.hangup(&mut a).await;
    let Case { seed, mode, anchored, rerouted, offerless } = case;
    eprintln!(
        "origin property {mode:?} seed {seed}: anchored {anchored}, rerouted {rerouted}, \
         offerless {offerless:?}, steps {steps:?}, {} descriptions judged, {} outside",
        j.ledger.judged, j.ledger.outside
    );
    let writers = [("alice", &w.alice), ("bob", &w.bob), ("bob", &first_bob)];
    let deviating: Vec<&str> =
        writers.iter().filter_map(|(party, writer)| writer.deviated.then_some(*party)).collect();
    let unread: Vec<&str> =
        writers.iter().filter_map(|(party, writer)| writer.unreadable.then_some(*party)).collect();
    stage.finish(&deviating, &unread, offerless == Some(false)).await;
    (j.ledger.changed, j.ledger.repeated)
}

fn seeds() -> Vec<u64> {
    let one = std::env::var("ORIGIN_PROPERTY_SEED").ok().and_then(|s| s.parse::<u64>().ok());
    let cases =
        std::env::var("ORIGIN_PROPERTY_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(CASES);
    one.map_or_else(|| (0..cases).collect(), |seed| vec![seed])
}

/// Run `run` on a paused runtime of its own, on a thread whose stack holds
/// a drawn case's nested steps as an unoptimised build lays them out.
fn paused<F: std::future::Future>(run: impl FnOnce() -> F + Send) -> F::Output
where
    F::Output: Send,
{
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn_scoped(scope, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .start_paused(true)
                    .build()
                    .expect("a paused runtime")
                    .block_on(Box::pin(run()))
            })
            .expect("a case thread")
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
    })
}

#[test]
fn by_default_each_dialog_carries_one_session_whatever_its_author_writes() {
    paused(|| async {
        for seed in seeds() {
            run_case(seed, Mode::Authored).await;
        }
    });
}

/// The owned origin's drawn calls: the default run judges both kinds of
/// step, a changed description (the version one up) and an unchanged one
/// (the version kept), so neither half of the version's rule goes unjudged.
#[test]
fn under_an_owned_origin_each_dialog_states_one_origin_of_the_stacks_own() {
    paused(|| async {
        let seeds = seeds();
        let (mut changed, mut repeated) = (0, 0);
        for &seed in &seeds {
            let (c, r) = run_case(seed, Mode::Owned(OriginAddress::Media)).await;
            (changed, repeated) = (changed + c, repeated + r);
        }
        eprintln!(
            "origin property owned: {changed} changed, {repeated} unchanged descriptions judged"
        );
        if seeds.len() > 1 {
            assert!(changed > 0 && repeated > 0, "{changed} changed, {repeated} unchanged");
        }
    });
}

/// The shape of RFC 3264 §8 a party breaks most often: its re-offer keeps
/// its sess-id, raises its version and changes its `o=` username and
/// address. The far party receives it under the session it holds.
async fn a_reoffer_changing_its_username_and_address(anchored: bool, mode: Mode) {
    let name = format!("origin-reoffer-username-address-{anchored}");
    let stage = Stage::new(&name, anchored, mode, Arc::new(AtomicBool::new(false))).await;
    let s = stage.scene();
    let mut alice = Party::new("alice", 2890844526, "192.0.2.10", 49170);
    let mut bob = Party::new("bob", 2808844564, "198.51.100.20", 5004);
    let mut j = Judge::new(s, anchored, mode);
    let offer = alice.describe(false, "sendrecv", Mutation::None);
    let mut call = s.alice.invite(&s.bob).with_sdp(&offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    j.sent_bob(uas.request().call_id().as_str(), uas.request().body());
    if mode == Mode::Authored && !anchored {
        let relayed = String::from_utf8_lossy(uas.request().body()).into_owned();
        assert_eq!(relayed, offer, "a plain relay leaves a compliant author's offer as written");
    }
    let answer = bob.describe(false, "sendrecv", Mutation::None);
    uas.respond(200, "OK").with_sdp(&answer).await;
    let ok = call.expect(200).await;
    if mode == Mode::Authored && !anchored {
        let relayed = String::from_utf8_lossy(ok.body()).into_owned();
        assert_eq!(relayed, answer, "a plain relay leaves a compliant author's answer as written");
    }
    j.alice_response(&ok);
    let mut a = call.ack().await;
    s.bob.receive("ACK").await;
    let call_ref = call::derive_call_ref("w0", a.call_id(), a.local_tag());
    let live = s.b2bua.live_call(&call_ref).expect("the answered call is live");
    let recorded = live.b_legs.first().and_then(|leg| leg.invite.as_ref()?.sent.clone());
    let recorded = String::from_utf8_lossy(&recorded.expect("the leg's INVITE").image).into_owned();
    let dialled = String::from_utf8_lossy(uas.request().body()).into_owned();
    let dialled_origin = dialled.split("\r\n").find(|l| l.starts_with("o=")).expect("an o= line");
    assert!(
        recorded.contains(dialled_origin),
        "the leg's INVITE record holds the INVITE that left"
    );

    let reoffer = alice.describe(true, "sendrecv", Mutation::UsernameAndAddress);
    let mut reinvite = a.reinvite(Some(&reoffer)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    j.sent_bob(at_bob.request().call_id().as_str(), at_bob.request().body());
    at_bob.respond(200, "OK").with_sdp(&bob.describe(false, "sendrecv", Mutation::None)).await;
    j.alice_response(&reinvite.expect(200).await);
    a.ack(None).await;
    s.bob.receive("ACK").await;

    s.hangup(&mut a).await;
    stage.finish(&["alice"], &[], false).await;
}

#[tokio::test(start_paused = true)]
async fn by_default_a_reoffer_changing_its_username_and_address_is_restated_plain() {
    a_reoffer_changing_its_username_and_address(false, Mode::Authored).await;
}

#[tokio::test(start_paused = true)]
async fn by_default_a_reoffer_changing_its_username_and_address_is_restated_anchored() {
    a_reoffer_changing_its_username_and_address(true, Mode::Authored).await;
}

#[tokio::test(start_paused = true)]
async fn under_an_owned_origin_a_reoffer_changing_its_username_and_address_leaves_plain() {
    a_reoffer_changing_its_username_and_address(false, Mode::Owned(OriginAddress::Media)).await;
}

#[tokio::test(start_paused = true)]
async fn under_an_owned_origin_a_reoffer_changing_its_username_and_address_leaves_anchored() {
    a_reoffer_changing_its_username_and_address(true, Mode::Owned(OriginAddress::Media)).await;
}

/// The other address an owned origin may state: the leg's signalling
/// address, the call anchored on the relay all the same.
#[tokio::test(start_paused = true)]
async fn an_owned_origin_at_the_signalling_address_states_it_on_an_anchored_call() {
    let mode = Mode::Owned(OriginAddress::Signalling);
    a_reoffer_changing_its_username_and_address(true, mode).await;
}
