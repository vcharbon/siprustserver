//! A party that refreshes its session while no connection opens to the other
//! (ADR-0094 §11): where its offer changes nothing, its key included, it is
//! answered here under the relay's key it was given, whichever side is
//! secured, and the relay hears nothing.

use scenario_harness::WaiverScope;
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};

use super::*;
use crate::secured::plain;

/// What the audit, which reads the numbers and the offers sent and not that
/// they reached nobody, finds of the stack in a call with a party away.
const UNREACHED: [&str; 3] = [
    "cseq-in-dialog-order",
    "no-new-offer-while-offer-pending",
    "no-re-invite-while-invite-in-progress",
];

/// The call of a stack that runs a timer on both legs, its parties over
/// connections.
struct Away {
    secured: Secured,
    net: SimulatedSignalingNetwork,
    call: Up,
    told: usize,
}

impl Away {
    async fn up(name: &str, security: MediaSecurity, (hers, his): (&str, &str)) -> Self {
        let net = SimulatedSignalingNetwork::new(20);
        let h = Harness::over_connections_of_known_peers(name, net.clone());
        let both = SessionTimers { caller: EVERY, callee: EVERY };
        let secured = timed_on(h, security, both).await;
        let call = up(&secured, (hers, his), ALL).await;
        let told = secured.anchored.commands().len();
        Self { secured, net, call, told }
    }

    /// `party`'s connection breaks and none opens to it.
    fn vanishes(&self, by_alice: bool) {
        let scene = &self.secured.anchored.scene;
        let party = if by_alice { &scene.alice } else { &scene.bob };
        let streams = self.net.streams();
        assert!(streams.reset(scene.b2bua.addr, party.addr()) > 0, "it had a connection");
        streams.set_dial(party.addr(), Dial::Refused);
    }

    /// A connection opens to the party away again. The requests lost meanwhile
    /// used numbers the party away never saw (RFC 3261 §12.2.2), and it answers
    /// none of their offers.
    fn is_back(&self, by_alice: bool) {
        let scene = &self.secured.anchored.scene;
        let party = if by_alice { &scene.alice } else { &scene.bob };
        party.hand_dialogs_to_driver();
        let why = "the requests between never reached it, which the wire hides";
        for rule in UNREACHED {
            scene.h.waive(WaiverScope::rule(rule, why).on_party("b2bua").conditional());
        }
        self.net.streams().set_dial(party.addr(), Dial::Answered);
    }

    /// The party away comes back and the call ends on both.
    async fn ends(mut self, by_alice: bool) {
        the_relay_hears_nothing(&self.secured, self.told);
        self.is_back(by_alice);
        let scene = &self.secured.anchored.scene;
        scene.hangup(&mut self.call.alices).await;
        assert!(self.secured.port.refused().is_empty(), "the relay takes every command");
        let found = UNREACHED.map(|rule| (rule, self.secured.anchored.scene.b2bua.addr));
        self.secured.anchored.finish_with_peer_finding(&found).await;
    }
}

/// The final `status` `from`'s `method`, offering `sdp`, draws; a 2xx to an
/// INVITE is acknowledged.
async fn refresh(from: &mut Dialog, (method, sdp): (InDialogMethod, &str), status: u16) -> Vec<u8> {
    let request = from.send_request(method).with_sdp(sdp).with_header("Allow", ALL);
    let request = request.with_header("Supported", "timer");
    let mut sent = request.with_header("Session-Expires", "90;refresher=uac").send().await;
    let answer = sent.expect(status).await;
    if method == InDialogMethod::Invite && status == 200 {
        from.ack(None).await;
    }
    answer.body().to_vec()
}

/// Alice, secured, refreshes under the key she has while bob is away: 200 with
/// the description she holds, by either method. Under another key it changes
/// what the relay is to hold: 500, and her own key again is taken.
#[tokio::test(start_paused = true)]
async fn a_secured_caller_is_answered_with_the_description_she_holds() {
    let lines = [line(7, SHA1_80, &key(SHA1_80, 0x10)), line(9, GCM_128, &key(GCM_128, 0x40))];
    let offer = |nth, lines: &[String]| securing(&Says::plain(nth).sdp(false), lines);
    let first = (&*offer(0, &lines), ANSWER);
    let mut away = Away::up("secured-away-caller", secured_caller(), first).await;
    away.vanishes(false);
    for method in [InDialogMethod::Invite, InDialogMethod::Update] {
        let given = refresh(&mut away.call.alices, (method, &offer(0, &lines)), 200).await;
        assert!(given == away.call.she_holds, "{method:?}: another description");
    }
    let rekeyed = [line(7, SHA1_80, &key(SHA1_80, 0x70))];
    for method in [InDialogMethod::Invite, InDialogMethod::Update] {
        refresh(&mut away.call.alices, (method, &offer(1, &rekeyed)), 500).await;
    }
    let again = (InDialogMethod::Invite, &*offer(2, &lines));
    let given = refresh(&mut away.call.alices, again, 200).await;
    assert!(given == away.call.she_holds, "her key again");
    away.ends(false).await;
}

/// Bob, secured, who holds the offer he was dialled with, a line a suite,
/// refreshes under a tag of his own while alice is away: one line answers his,
/// under the key that offer gave him for the suite he speaks.
#[tokio::test(start_paused = true)]
async fn a_secured_callee_is_answered_one_line_of_those_he_holds() {
    let his = key(GCM_128, 0x40);
    let first = (OFFER, &*securing(ANSWER, &[line(2, GCM_128, &his)]));
    let mut away = Away::up("secured-away-callee", secured_callee(), first).await;
    let given = line(5, GCM_128, &away.secured.port.granted(CALLEE)[1]);
    away.vanishes(true);
    let offer = securing(&Says::plain(1).sdp(true), &[line(5, GCM_128, &his)]);
    for method in [InDialogMethod::Invite, InDialogMethod::Update] {
        let answer = refresh(&mut away.call.bobs, (method, &offer), 200).await;
        assert!(stated(&answer) == under(std::slice::from_ref(&given)), "{method:?}");
    }
    away.ends(true).await;
}

/// Bob, in the clear, refreshes while alice, secured, is away: 200 with the
/// description he holds, which states no key.
#[tokio::test(start_paused = true)]
async fn a_plain_party_is_answered_in_the_clear_while_the_secured_one_is_away() {
    let hers = securing(OFFER, &[line(7, SHA1_80, &key(SHA1_80, 0x10))]);
    let mut away = Away::up("secured-away-plain", secured_caller(), (&hers, ANSWER)).await;
    away.vanishes(true);
    for method in [InDialogMethod::Invite, InDialogMethod::Update] {
        let given = refresh(&mut away.call.bobs, (method, ANSWER), 200).await;
        assert!(given == away.call.he_holds, "{method:?}: another description");
        assert!(stated(&given) == plain(), "{method:?}: a key");
    }
    away.ends(true).await;
}
