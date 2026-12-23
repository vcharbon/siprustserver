//! **A copy of a settled request draws no second final though a later request
//! overtook it.** The primary freezes with copies of a request unread; the
//! backup settles that request, then a later re-INVITE of the same party. The
//! thawed primary reads the copies: their CSeq is below the dialog's last
//! one, which RFC 3261 §12.2.2 answers 500 for a new request. They are no new
//! request: the record holds their transaction answered (§17.2.1, §17.2.2),
//! so that party sees one final status per request.
//!
//! ```text
//!   F         b1 frozen: socket, router, running time, both stream directions
//!   F+0.2 s   alice ─request 1002─▶ proxy ─▶ b1's socket, again at F+0.7 s
//!   F+3 s     the proxy reads b1 dead
//!   F+3.7 s   alice's next copy ─▶ b2: taken over, settled with bob
//!   F+6.5 s   alice ─re-INVITE 1003─▶ b2 ─▶ bob, 200, ACK
//!   F+8 s     b1 thaws with the streams back and reads the copies of 1002
//! ```
//!
//! Timing axes: those of `reinvite_copies_unread_at_the_freeze`, the later
//! re-INVITE over before the thaw.
//!
//! Beyond the failover sweep: no sweep fault freezes a worker alone.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use b2bua_harness::InboundPace;
use failover_harness::cluster::ClusterRecipe;
use failover_harness::sweep::BOB;
use failover_harness::WorkerHealth;
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use crate::call_terminate_on_backup::OFFER;
use crate::inflight_resend::last_request_sent;
use crate::reinvite_copies_unread_at_the_freeze::{freeze, thaw};
use crate::request_settled_by_the_copy::{answer, Final, Round, Scene};
use crate::thaw_after_a_takeover::{advance_to, T1};

/// The CSeq number of the caller's first request in her dialog.
const FIRST_CSEQ: u32 = 1_002;
/// When the first request leaves the caller, after the freeze.
const ASKED_AT: Duration = Duration::from_millis(200);
/// When the proxy reads the frozen primary dead, after the freeze.
const READ_DEAD_AT: Duration = Duration::from_millis(3_000);
/// When the later re-INVITE leaves the caller, after the freeze: the first
/// request is settled.
const LATER_AT: Duration = Duration::from_millis(6_500);
/// When the primary thaws, after the freeze.
const THAWS_AT: Duration = Duration::from_millis(8_000);
/// From the thaw past the catch-up bound (`B2BUA_THAW_CATCHUP_MS`, 2 s): the
/// copies held behind it are served.
const COPIES_SERVED_WITHIN: Duration = Duration::from_millis(3_000);

/// The final statuses the caller drew for her request numbered `cseq`.
fn finals_of(s: &Scene, cseq: u32) -> BTreeSet<u16> {
    let parser = CustomParser::new();
    let entries = s.cluster.fh.sip_entries();
    let to_her = entries.iter().filter(|e| e.to == s.alice.addr());
    to_her
        .filter_map(|e| match parser.parse(&e.raw) {
            Ok(SipMessage::Response(r)) if r.cseq().seq() == cseq => Some(r.status()),
            _ => None,
        })
        .filter(|status| *status >= 200)
        .collect()
}

/// The caller's last `method`, unanswered, goes again (RFC 3261 §17.1).
async fn goes_again(s: &Scene, method: InDialogMethod) {
    let sent = Method::from(method.as_str());
    let (copy, to) = last_request_sent(&s.cluster.fh, s.alice.addr(), &sent);
    s.alice.try_send_datagram(&copy, to).await.expect("the request goes again");
}

async fn overtaken(name: &str, method: InDialogMethod, end: Final, drawn: u16) {
    let socket = InboundPace::new();
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.inbound_paces = HashMap::from([("b1".to_string(), socket.clone())]);
    let (mut s, mut caller, _callee) = Scene::answered_from(name, &recipe).await;

    let frozen = s.cluster.fh.now_ms();
    freeze(&mut s, &socket);
    advance_to(&s.cluster.fh, frozen, ASKED_AT).await;
    let mut round = match method {
        InDialogMethod::Invite => Round::Reinvite(caller.reinvite(Some(OFFER)).await),
        _ => Round::Plain(caller.request(method, None).await),
    };
    advance_to(&s.cluster.fh, frozen, ASKED_AT + T1).await;
    goes_again(&s, method).await;
    advance_to(&s.cluster.fh, frozen, READ_DEAD_AT).await;
    s.cluster.proxy.set_health(&s.placement.primary, WorkerHealth::Dead);
    advance_to(&s.cluster.fh, frozen, ASKED_AT + 7 * T1).await;
    goes_again(&s, method).await;
    let mut asked = s.bob.receive_tolerating(method.as_str(), &["OPTIONS"]).await;
    answer((&s, &mut caller), &mut round, &mut asked, end).await;

    advance_to(&s.cluster.fh, frozen, LATER_AT).await;
    let mut later = Round::Reinvite(caller.reinvite(Some(OFFER)).await);
    let mut asked = s.bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    answer((&s, &mut caller), &mut later, &mut asked, Final::Accepted).await;

    advance_to(&s.cluster.fh, frozen, THAWS_AT).await;
    thaw(&mut s, &socket);
    s.stays_up(COPIES_SERVED_WITHIN).await;
    assert_eq!(finals_of(&s, FIRST_CSEQ), BTreeSet::from([drawn]), "one final status for 1002");
    s.goes_on().await;
    assert_eq!(finals_of(&s, FIRST_CSEQ), BTreeSet::from([drawn]), "one final status for 1002");
    s.ends(caller).await;
}

macro_rules! cell {
    ($name:ident, $method:ident, $end:ident, $drawn:literal) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            overtaken(stringify!($name), InDialogMethod::$method, Final::$end, $drawn).await;
        }
    };
}

cell!(a_refused_reinvite_overtaken, Invite, Refused, 488);
cell!(an_accepted_reinvite_overtaken, Invite, Accepted, 200);
cell!(an_info_overtaken, Info, Accepted, 200);
