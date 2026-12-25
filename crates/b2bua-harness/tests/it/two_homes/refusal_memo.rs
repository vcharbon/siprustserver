//! The refusal memo across homes (ADR-0079 appendix, ADR-0080 Limits): one
//! memo serves every home, keyed by the INVITE's branch, Call-ID and
//! From-tag. The ingress brake on the north home refuses alice's INVITE;
//! carol then sends the south home an INVITE under the same branch, Call-ID
//! and From-tag, everything else of hers, the brake no longer engaged. It
//! is a copy of alice's refused INVITE to the memo: refused again by the
//! south home's brake, counted as a copy, nothing dialled. Its 503 is built
//! from carol's own request and reaches her; alice draws nothing more (RFC
//! 3261 §8.2.7, §18.2.2). The fabric sends a hook's reply from the endpoint
//! the hook sits on; the runner kit's real-socket test reads that source.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua::admission::Class;
use b2bua::ingress_brake::IngressBrakeConfig;
use scenario_harness::{Agent, Harness, WaiverScope};
use sip_message::{SipMessage, SipResponse};

use super::wrong_home::routes;
use super::{TwoHomes, HOME_NORTH, HOME_SOUTH, SOUTH};

const CALL_ID: &str = "refusal-memo@192.0.2.1";
const FROM: &str = "<sip:alice@192.0.2.1>;tag=refusal-memo-alice";
const BRANCH: &str = "z9hG4bK-refusal-memo";

/// One party's INVITE under the memo's shared identity, everything outside
/// it the party's own: its Via's sent-by, To, CSeq and Contact.
struct Invite<'a> {
    from: &'a Agent,
    home: &'a str,
    to: &'a str,
    cseq: u32,
}

impl Invite<'_> {
    /// The request `method` of this INVITE's transaction: the INVITE, or the
    /// ACK of its final `answer` (RFC 3261 §17.1.1.3).
    fn wire(&self, method: &str, answer: Option<&SipResponse>) -> Vec<u8> {
        let to = answer.map_or_else(
            || self.to.to_string(),
            |answer| b2bua_harness::stated_by_response(answer, "To").expect("the final's To"),
        );
        format!(
            "{method} sip:1555@{home} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {via};branch={BRANCH}\r\n\
             Max-Forwards: 70\r\n\
             From: {FROM}\r\n\
             To: {to}\r\n\
             Call-ID: {CALL_ID}\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: <sip:{name}@{via}>\r\n\
             Content-Length: 0\r\n\r\n",
            home = self.home,
            via = self.from.addr(),
            cseq = self.cseq,
            name = self.from.name(),
        )
        .into_bytes()
    }

    /// Send this INVITE to `home`, then ACK each final it draws within
    /// 500 ms: those finals.
    async fn send(&self, run: &TwoHomes, home: SocketAddr) -> Vec<SipResponse> {
        self.from.try_send_datagram(&self.wire("INVITE", None), home).await.expect("it leaves");
        run.h.advance(Duration::from_millis(500)).await;
        let mut finals = Vec::new();
        while let Some(message) = self.from.take_queued().await {
            match message {
                SipMessage::Response(resp) if resp.status() >= 200 => finals.push(resp),
                SipMessage::Response(_) => {}
                SipMessage::Request(req) => panic!("{} got a {}", self.from.name(), req.method()),
            }
        }
        for answer in &finals {
            let ack = self.wire("ACK", Some(answer));
            self.from.try_send_datagram(&ack, home).await.expect("the ACK leaves");
        }
        finals
    }
}

/// The value of the header `name` of `answer`.
fn line(answer: &SipResponse, name: &str) -> String {
    b2bua_harness::stated_by_response(answer, name).unwrap_or_else(|| panic!("no {name}"))
}

/// alice's INVITE refused by the brake on the north home, then carol's under
/// its identity on the south home, the brake released: one refusal and its
/// copy, each answered with a 503 built from its own request.
#[tokio::test(start_paused = true)]
async fn an_invite_refused_on_one_home_is_refused_as_its_copy_on_the_other() {
    let h = Harness::of_unnamed_peers("two-homes-refusal-memo", super::COPY_FROM_ANOTHER);
    let run = TwoHomes::start_on(h, routes, |sut| {
        sut.ingress_brake(IngressBrakeConfig::by_depth(256, 50))
    })
    .await;
    let why = "carol states alice's branch, Call-ID and From-tag: the identity under test";
    for rule in ["mid-dialog-wire-destination", "mid-dialog-tags"] {
        run.h.waive(WaiverScope::rule(rule, why).on_party("carol").conditional());
    }
    let brake = run.sut.ingress_brake().expect("the brake is installed").clone();
    let (north, south) = (run.sut.addr, run.sut.home_addr(SOUTH));

    let alice = Invite { from: &run.alice, home: HOME_NORTH, to: "<sip:1555@192.0.2.10>", cseq: 1 };
    run.sut.force_brake_depth(Some(200));
    let alices = alice.send(&run, north).await;
    run.sut.force_brake_depth(None);
    let statuses: Vec<u16> = alices.iter().map(SipResponse::status).collect();
    assert_eq!(statuses, vec![503], "the brake refuses alice's INVITE");
    assert_eq!(brake.refused(Class::Normal), 1, "refused first on the north home");

    let carol =
        Invite { from: &run.carol, home: HOME_SOUTH, to: "<sip:1555@198.51.100.10>", cseq: 7 };
    let carols = carol.send(&run, south).await;
    let statuses: Vec<u16> = carols.iter().map(SipResponse::status).collect();
    assert_eq!(statuses, vec![503], "the memo refuses carol's INVITE as a copy of alice's");
    let refusal = &carols[0];
    let via = format!("SIP/2.0/UDP {};branch={BRANCH}", run.carol.addr());
    assert!(line(refusal, "Via").starts_with(&via), "carol's own Via: {refusal:?}");
    assert!(line(refusal, "To").starts_with("<sip:1555@198.51.100.10>;tag="), "{refusal:?}");
    assert_eq!(line(refusal, "CSeq"), "7 INVITE", "carol's own CSeq");
    assert_eq!(brake.refused(Class::Normal), 1, "no second first refusal");
    assert_eq!(brake.refused_copies(), 1, "carol's INVITE is the copy");
    assert_eq!(run.sut.new_calls().total(), 1, "one INVITE counted");

    run.h.advance(Duration::from_millis(500)).await;
    assert!(run.alice.take_queued().await.is_none(), "alice draws nothing more");
    assert!(run.bob.take_queued().await.is_none(), "nothing is dialled");
    run.finish().await;
}
