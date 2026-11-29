//! Imperative call-choreography primitives — the canonical INVITE/180/200/ACK
//! dance, parameterised only on the address the caller routes *through*.
//!
//! # Use these; don't re-type the dance
//!
//! Every "set the call up, then test the interesting part" test runs the same
//! happy-path handshake: caller INVITEs (with an SDP offer) through some `via`
//! address; callee rings (180) then answers (200 with an SDP answer); the ACK
//! is relayed end-to-end. The ONLY thing that differs between the single-SUT
//! b2bua tests and the HA failover tests is the `via` address — a `B2buaSut`
//! addr for single-SUT, a front-proxy VIP for HA. So that dance lives here,
//! once, operating purely on [`Agent`] + a [`SocketAddr`]:
//!
//! - [`establish`] — the 90% case: full 180-then-200 handshake, default SDP,
//!   returns the caller's [`Dialog`].
//! - [`hangup`] — the BYE/200 teardown half nearly every test repeats.
//! - [`Call`] — a small builder for the variants (no 180, custom SDP) the HA
//!   tests need, and the media variant ([`Call::with_media`]): both parties
//!   talk from the answer to the BYE, judged at the run's `finish`.
//! - [`hold`] / [`resume`] / [`reoffer`] — the re-INVITE of a call with media
//!   that changes its direction (RFC 3264 §8.4).
//!
//! This is the imperative **callflow choreography** primitive. It is distinct
//! from the ADR-0018 registered "Callflow shape" (a parameterised, named
//! template in the e2e test-management framework): this one is just a function
//! you call inline from a `#[tokio::test]`.
//!
//! Opt out only when the *subject* of the test is the handshake itself — a test
//! that asserts on the intermediate 18x, on the relayed SDP bodies, that injects
//! a non-2xx final response, or that crashes/partitions a node mid-handshake
//! must keep driving the dance by hand. When in doubt, leave it by hand.

use std::net::SocketAddr;
use std::time::Duration;

use crate::{Agent, Dialog};

/// How long a party with media takes to answer a re-offer once it took it
/// ([`reoffer`]).
pub const ANSWER_TURN: Duration = Duration::from_millis(1);

/// Canonical minimal SDP offer used by [`establish`] / [`Call`]. A single audio
/// `m=` line — enough for the B2BUA to relay; tests that don't probe media
/// don't care about its contents.
pub const OFFER_SDP: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
/// Canonical minimal SDP answer used by [`establish`] / [`Call`]. See [`OFFER_SDP`].
pub const ANSWER_SDP: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// Establish a confirmed dialog: `caller` INVITEs (default [`OFFER_SDP`]) through
/// `via`; `callee` rings (180) then answers (200, default [`ANSWER_SDP`]); the ACK
/// is relayed. Returns the caller's [`Dialog`]. `via` is the address the caller
/// routes through — a `B2buaSut` addr for single-SUT tests, a front-proxy VIP for
/// HA tests; that address is the ONLY thing that differs between the two stacks.
/// For variations (no 180, custom SDP) use [`Call`].
pub async fn establish(caller: &Agent, callee: &Agent, via: SocketAddr) -> Dialog {
    Call::new(caller, callee, via).establish().await
}

/// `dialog` owner sends BYE; `callee` answers 200. The teardown half of a call —
/// the BYE/200 pattern nearly every test repeats after the interesting part.
/// A call with media ([`Call::with_media`]) first goes on until each party
/// heard one clip of the other; then both fall silent and what they sent is
/// delivered before the BYE leaves.
pub async fn hangup(dialog: &mut Dialog, callee: &Agent) {
    dialog.owner().voice.wind_down(&callee.voice).await;
    let mut bye = dialog.bye().await;
    callee.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// Hold a call with media (RFC 3264 §8.4): `dialog`'s owner re-offers its
/// stream send-only; `callee` answers receive-only and stops sending at its
/// answer.
pub async fn hold(dialog: &mut Dialog, callee: &Agent) {
    dialog.owner().media().hold();
    reoffer(dialog, callee).await;
}

/// Resume a held call with media: `dialog`'s owner re-offers its stream
/// send-receive; `callee` answers send-receive and sends again from its
/// answer.
pub async fn resume(dialog: &mut Dialog, callee: &Agent) {
    dialog.owner().media().resume();
    reoffer(dialog, callee).await;
}

/// `dialog`'s owner re-INVITEs `callee` with its current offer; `callee`
/// answers 200 with its answer; the ACK is relayed. Each party takes the
/// exchange as the RFC puts it in force for it (RFC 3264 §8.3.2). The answer
/// leaves [`ANSWER_TURN`] after the offer's receipt: an answer is in force
/// for its sender from the millisecond of its send, so a packet the callee
/// sent at the offer's instant, before its answer silenced it, never shares
/// that millisecond.
pub async fn reoffer(dialog: &mut Dialog, callee: &Agent) {
    let caller = dialog.owner().media();
    let offer = caller.offer();
    let mut reinvite = dialog.reinvite(Some(&offer)).await;
    let mut uas = callee.receive("INVITE").await;
    callee.media().take_offer(uas.request());
    let answer = callee.media().answer();
    sip_clock::testkit::advance_settled(ANSWER_TURN).await;
    uas.respond(200, "OK").with_sdp(&answer).await;
    callee.media().answered();
    let ok = reinvite.expect(200).await;
    caller.take_answer(&ok);
    dialog.ack(None).await;
    callee.receive("ACK").await;
}

/// Builder for the happy-path handshake variants. The defaults match
/// [`establish`] (ring=true, [`OFFER_SDP`]/[`ANSWER_SDP`]); chain
/// [`no_ring`](Self::no_ring)/[`offer`](Self::offer)/[`answer`](Self::answer)
/// for the few tests that need a 200-only answer or custom bodies, or
/// [`with_media`](Self::with_media) for a call whose parties talk, then
/// [`establish`](Self::establish).
pub struct Call<'a> {
    caller: &'a Agent,
    callee: &'a Agent,
    via: SocketAddr,
    offer: Option<&'a str>,
    answer: Option<&'a str>,
    ring: bool,
    media: bool,
}

impl<'a> Call<'a> {
    /// New call from `caller` to `callee` routed through `via`, with the
    /// canonical defaults (rings 180, [`OFFER_SDP`]/[`ANSWER_SDP`], no media).
    pub fn new(caller: &'a Agent, callee: &'a Agent, via: SocketAddr) -> Self {
        Self { caller, callee, via, offer: None, answer: None, ring: true, media: false }
    }

    /// The media variant: each party binds its media ([`Agent::media`]) and
    /// states its own description; the callee says its clip from its answer
    /// and the caller its own from the answer's receipt, until the BYE; and
    /// the run's end asserts that each heard the other's clip, beside the
    /// media rules every run with media meets. Refused with
    /// [`offer`](Self::offer) or [`answer`](Self::answer): the parties state
    /// their own descriptions.
    pub fn with_media(mut self) -> Self {
        self.media = true;
        self
    }

    /// Skip the 180 — callee answers 200 directly (the HA "200-only" variant).
    pub fn no_ring(mut self) -> Self {
        self.ring = false;
        self
    }

    /// Override the INVITE's SDP offer body.
    pub fn offer(mut self, sdp: &'a str) -> Self {
        self.offer = Some(sdp);
        self
    }

    /// Override the 200's SDP answer body.
    pub fn answer(mut self, sdp: &'a str) -> Self {
        self.answer = Some(sdp);
        self
    }

    /// Run the handshake and return the caller's confirmed [`Dialog`].
    pub async fn establish(self) -> Dialog {
        if self.media {
            return self.establish_with_media().await;
        }
        let offer = self.offer.unwrap_or(OFFER_SDP);
        let answer = self.answer.unwrap_or(ANSWER_SDP);
        let mut call =
            self.caller.invite(self.callee).with_sdp(offer).through(self.via).send().await;
        let mut uas = self.callee.receive("INVITE").await;
        if self.ring {
            uas.respond(180, "Ringing").await;
            call.expect(180).await;
        }
        uas.respond(200, "OK").with_sdp(answer).await;
        call.expect(200).await;
        let dialog = call.ack().await;
        self.callee.receive("ACK").await;
        dialog
    }

    /// The handshake of the media variant ([`with_media`](Self::with_media)).
    async fn establish_with_media(self) -> Dialog {
        assert!(
            self.offer.is_none() && self.answer.is_none(),
            "a call with media states its parties' own descriptions: drop offer() and answer()"
        );
        let (caller, callee) = (self.caller.media(), self.callee.media());
        caller.bind().await;
        callee.bind().await;
        let offer = caller.offer();
        let mut call =
            self.caller.invite(self.callee).with_sdp(&offer).through(self.via).send().await;
        let mut uas = self.callee.receive("INVITE").await;
        callee.take_offer(uas.request());
        if self.ring {
            uas.respond(180, "Ringing").await;
            call.expect(180).await;
        }
        let answer = callee.answer();
        uas.respond(200, "OK").with_sdp(&answer).await;
        callee.answered();
        let ok = call.expect(200).await;
        caller.take_answer(&ok);
        let dialog = call.ack().await;
        self.callee.receive("ACK").await;
        caller.hears(self.callee);
        callee.hears(self.caller);
        dialog
    }
}
