//! A transfer across two homes (RFC 3515): the callee REFERs the caller to a
//! target the decision names, which the stack dials on the home the decision
//! names, else on the home of the leg the REFER arrived on (ADR-0080 §1). A
//! name no home bears refuses the transfer: nothing is dialled. Every request
//! the stack originates for it leaves from, and states, the home of the leg
//! it goes out on: the NOTIFYs to the referrer, the target's INVITE with the
//! held description of the caller's session, and the re-INVITEs that realign
//! the target and the caller.

use std::time::Duration;

use b2bua_harness::HomeRoutes;
use scenario_harness::{Agent, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::Event;

use super::{connections, ip_of, via_at, TwoHomes, HOME_NORTH, HOME_SOUTH, NORTH, SOUTH};

const OFFER: &str = "v=0\r\no=caller 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=callee 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const TARGET_ANSWER: &str = "v=0\r\no=target 9 8 IN IP4 198.51.100.2\r\ns=-\r\nc=IN IP4 198.51.100.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const TARGET_ACTIVE: &str = "v=0\r\no=target 9 9 IN IP4 198.51.100.2\r\ns=-\r\nc=IN IP4 198.51.100.2\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const CALLER_REALIGNED: &str = "v=0\r\no=caller 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The parties of one transfer: who calls through which home, who answers
/// and REFERs, the target the REFER names and the home the decision names
/// for it, if any.
struct Transfer<'a> {
    caller: &'a Agent,
    through: &'a str,
    referrer: &'a Agent,
    target: Agent,
    named: Option<&'a str>,
}

/// The `X-Api-Call` instruction authorizing a transfer to `target`, on the
/// home `named` when it names one.
fn allow(target: &Agent, named: Option<&str>) -> String {
    let at = target.addr();
    let home = named.map(|name| format!(r#","home":"{name}""#)).unwrap_or_default();
    format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}{home}}}}}"#,
        at.ip(),
        at.port()
    )
}

/// The NOTIFY `txn` carries a refer subscription's state, from `home`.
fn assert_notify(txn: &ServerTxn, home: &str) {
    let req = txn.request();
    let event = req.header::<Event>().expect("an Event").expect("a readable Event");
    assert!(event.is("refer"), "the NOTIFY's Event: {:?}", event.token());
    assert_eq!(via_at(req.top_via()), home, "the NOTIFY at the referrer");
}

/// The Refer-To of a REFER naming `target` at its own address.
fn refer_to(target: &Agent) -> String {
    format!("<sip:target@{}>", target.addr())
}

/// [`referred_as`] naming `t.target` at its own address.
async fn referred(
    t: &Transfer<'_>,
    referrer_home: &str,
) -> (scenario_harness::Dialog, scenario_harness::Dialog) {
    referred_as(t, referrer_home, &refer_to(&t.target)).await
}

/// `t`'s caller calls its referrer through the home at `t.through`, the
/// referrer REFERs her to `t.target` under the Refer-To `refer_to` and is
/// told the REFER is under way by a NOTIFY from `referrer_home`: the
/// caller's dialog, the referrer's.
async fn referred_as(
    t: &Transfer<'_>,
    referrer_home: &str,
    refer_to: &str,
) -> (scenario_harness::Dialog, scenario_harness::Dialog) {
    let through = super::home(t.through);
    let mut call = t.caller.invite(t.referrer).with_sdp(OFFER).through(through).send().await;
    let mut uas = t.referrer.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let caller_dialog = call.ack().await;
    t.referrer.receive("ACK").await;
    let mut referrer_dialog = uas.dialog();

    let mut refer = referrer_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", refer_to)
        .with_header("X-Api-Call", &allow(&t.target, t.named))
        .send()
        .await;
    refer.expect(202).await;
    let mut trying = t.referrer.receive("NOTIFY").await;
    assert_notify(&trying, referrer_home);
    trying.respond(200, "OK").await;
    (caller_dialog, referrer_dialog)
}

/// [`transfer_as`] naming `t.target` at its own address.
async fn transfer(t: Transfer<'_>, homes: (&str, &str, &str)) {
    let refer_to = refer_to(&t.target);
    transfer_as(t, homes, &refer_to).await;
}

/// `t`'s transfer, [`referred_as`] under `refer_to`, completed and the call
/// ended with the caller's hang-up; each request the stack originates is
/// checked against the home of the leg it leaves on: `referrer_home` for the
/// referrer's, `caller_home` for the caller's, `target_home` for the
/// target's. The INVITE the target got.
async fn transfer_as(
    t: Transfer<'_>,
    (caller_home, referrer_home, target_home): (&str, &str, &str),
    refer_to: &str,
) -> sip_message::SipRequest {
    let (mut caller_dialog, _referrer_dialog) = referred_as(&t, referrer_home, refer_to).await;
    let mut dialled = t.target.receive("INVITE").await;
    let invite = dialled.request().clone();
    assert_eq!(via_at(invite.top_via()), target_home, "the target's INVITE");
    let held = String::from_utf8_lossy(invite.body()).into_owned();
    assert_eq!(connections(invite.body()), vec![ip_of(target_home)], "the held c=: {held}");
    dialled.respond(200, "OK").with_sdp(TARGET_ANSWER).await;
    t.target.receive("ACK").await;
    let mut done = t.referrer.receive("NOTIFY").await;
    assert_notify(&done, referrer_home);
    done.respond(200, "OK").await;

    let mut target_realign = t.target.receive("INVITE").await;
    assert_eq!(via_at(target_realign.request().top_via()), target_home, "the target's re-INVITE");
    target_realign.respond(200, "OK").with_sdp(TARGET_ACTIVE).await;
    t.target.receive("ACK").await;
    let mut caller_realign = t.caller.receive("INVITE").await;
    assert_eq!(via_at(caller_realign.request().top_via()), caller_home, "the caller's re-INVITE");
    caller_realign.respond(200, "OK").with_sdp(CALLER_REALIGNED).await;
    t.caller.receive("ACK").await;

    let mut released = t.referrer.receive("BYE").await;
    assert_eq!(via_at(released.request().top_via()), referrer_home, "the referrer's release");
    released.respond(200, "OK").await;
    let mut bye = caller_dialog.bye().await;
    t.target.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    invite
}

/// A node of two homes where alice calls bob, dialled on the south home,
/// its transfers on.
async fn alice_to_bob(name: &str) -> TwoHomes {
    TwoHomes::start(name, |p| HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH).transfers()).await
}

/// carol calls alice from the south home, alice REFERs her to bob and the
/// decision names the south home: bob is dialled on it, the caller's.
#[tokio::test(start_paused = true)]
async fn a_transfer_of_a_south_caller_dials_its_target_on_the_home_the_decision_names() {
    let run = TwoHomes::start("two-homes-transfer-south-caller", |p| {
        HomeRoutes::new(NORTH).route(SOUTH, p.alice, NORTH).transfers()
    })
    .await;
    let target = run.bob.clone().transfer_target();
    let (caller, referrer, named) = (&run.carol, &run.alice, Some(SOUTH));
    let parties = Transfer { caller, through: HOME_SOUTH, referrer, target, named };
    transfer(parties, (HOME_SOUTH, HOME_NORTH, HOME_SOUTH)).await;
    run.finish().await;
}

/// alice calls bob from the north home, bob REFERs her to dave and the
/// decision names the north home: the referrer's NOTIFYs leave from his home,
/// the south one, and dave is dialled on the north one.
#[tokio::test(start_paused = true)]
async fn a_transfer_by_a_south_referrer_notifies_it_from_the_south_home() {
    let run = alice_to_bob("two-homes-transfer-south-referrer").await;
    let target = run.dave.clone().transfer_target();
    let (caller, referrer, named) = (&run.alice, &run.bob, Some(NORTH));
    let parties = Transfer { caller, through: HOME_NORTH, referrer, target, named };
    transfer(parties, (HOME_NORTH, HOME_SOUTH, HOME_NORTH)).await;
    run.finish().await;
}

/// alice calls bob, bob REFERs her to carol of his own network and the
/// decision names the south home: carol is dialled on it.
#[tokio::test(start_paused = true)]
async fn a_transfer_target_the_decision_puts_on_the_south_home_is_dialled_on_it() {
    let run = alice_to_bob("two-homes-transfer-named-south").await;
    let target = run.carol.clone().transfer_target();
    let (caller, referrer, named) = (&run.alice, &run.bob, Some(SOUTH));
    let parties = Transfer { caller, through: HOME_NORTH, referrer, target, named };
    transfer(parties, (HOME_NORTH, HOME_SOUTH, HOME_SOUTH)).await;
    run.finish().await;
}

/// alice calls bob, bob REFERs her to carol and the decision names no home:
/// carol is dialled on the home the REFER arrived on, bob's, the south one.
#[tokio::test(start_paused = true)]
async fn a_transfer_target_no_decision_places_is_dialled_on_the_referrers_home() {
    let run = alice_to_bob("two-homes-transfer-unnamed").await;
    let target = run.carol.clone().transfer_target();
    let (caller, referrer) = (&run.alice, &run.bob);
    let parties = Transfer { caller, through: HOME_NORTH, referrer, target, named: None };
    transfer(parties, (HOME_NORTH, HOME_SOUTH, HOME_SOUTH)).await;
    run.finish().await;
}

/// bob, on the south home, REFERs alice to a URI naming that home, and the
/// decision puts the target, dave, on the north home with no Request-URI of
/// its own: dave's INVITE is addressed to the Refer-To URI as bob wrote it
/// (RFC 3515 §2.4.2), what a party wrote crossing as written (ADR-0080 §2).
#[tokio::test(start_paused = true)]
async fn a_refer_to_naming_the_referrers_home_addresses_the_target_as_written() {
    let run = alice_to_bob("two-homes-transfer-refer-to-as-written").await;
    let target = run.dave.clone().transfer_target();
    let (caller, referrer, named) = (&run.alice, &run.bob, Some(NORTH));
    let parties = Transfer { caller, through: HOME_NORTH, referrer, target, named };
    let homes = (HOME_NORTH, HOME_SOUTH, HOME_NORTH);
    let invite = transfer_as(parties, homes, &format!("<sip:1555@{HOME_SOUTH}>")).await;
    assert_eq!(
        invite.request_uri().to_string(),
        format!("sip:1555@{HOME_SOUTH}"),
        "as bob wrote it"
    );
    run.finish().await;
}

/// bob REFERs alice to carol and the decision names a home the node does not
/// serve: the transfer is refused, bob told so by a NOTIFY ending the
/// subscription with a 503 from the south home, nothing is dialled on any
/// home, and the call goes on until alice hangs up.
#[tokio::test(start_paused = true)]
async fn a_transfer_target_on_a_home_the_node_does_not_serve_is_refused() {
    let run = alice_to_bob("two-homes-transfer-unknown-home").await;
    let target = run.carol.clone().transfer_target();
    let (caller, referrer) = (&run.alice, &run.bob);
    let parties = Transfer { caller, through: HOME_NORTH, referrer, target, named: Some("east") };
    let (mut caller_dialog, _referrer_dialog) = referred(&parties, HOME_SOUTH).await;
    let mut refused = run.bob.receive("NOTIFY").await;
    assert_notify(&refused, HOME_SOUTH);
    let frag = String::from_utf8_lossy(refused.request().body()).into_owned();
    assert!(frag.starts_with("SIP/2.0 503"), "the NOTIFY's status: {frag}");
    refused.respond(200, "OK").await;
    run.h.advance(Duration::from_millis(500)).await;
    for party in [&run.carol, &run.dave, &run.alice] {
        assert!(party.take_queued().await.is_none(), "nothing reaches {}", party.name());
    }
    let mut bye = caller_dialog.bye().await;
    run.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
