//! The CANCEL minted for the callee on the caller's own carries what she
//! stated on hers (RFC 3261 §16.6), less the advertisement headers §20 Table 2
//! marks "not applicable" on a CANCEL: `Allow` and the `Accept` family. A
//! `Supported` is optional there (Table 3).

use b2bua_harness::B2buaScene;
use sip_message::header::HeaderName;
use sip_message::SipRequest;

/// The lines a CANCEL may carry: the cause, the option tags, a vendor
/// extension.
const RIDING: &[(&str, &str)] = &[
    ("Reason", "Q.850;cause=16;text=\"given up\""),
    ("Supported", "timer"),
    ("X-Vendor-Note", "cancelled"),
];

/// The lines a sender MUST NOT place on a CANCEL, which a peer may still put
/// on it.
const NOT_APPLICABLE_ON_CANCEL: &[(&str, &str)] = &[
    ("Allow", "INVITE, ACK, BYE, CANCEL, OPTIONS"),
    ("Accept", "application/sdp"),
    ("Accept-Encoding", "identity"),
    ("Accept-Language", "en"),
];

fn lines(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw(HeaderName::from(name)).map(str::to_string).collect()
}

#[tokio::test(start_paused = true)]
async fn an_advertisement_the_rfc_excludes_from_a_cancel_stays_behind() {
    let s = B2buaScene::new("b2bua-cancel-not-applicable").await;
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;

    let stated: Vec<(&str, &str)> =
        RIDING.iter().chain(NOT_APPLICABLE_ON_CANCEL).copied().collect();
    let mut cancelling = call.cancel_stating(&stated).await;
    cancelling.expect(200).await;
    let mut cancelled = s.bob.receive("CANCEL").await;
    let cancel = cancelled.request().clone();
    cancelled.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    call.expect(487).await;
    let _report = s.finish().await;

    for (name, value) in RIDING {
        assert_eq!(lines(&cancel, name), [*value], "{name} rides the callee's CANCEL");
    }
    for (name, _) in NOT_APPLICABLE_ON_CANCEL {
        assert!(lines(&cancel, name).is_empty(), "{name} stays behind on the CANCEL: {cancel:?}");
    }
}
