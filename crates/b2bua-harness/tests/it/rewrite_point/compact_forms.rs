//! A header named by a compact form whose long name is an extension header's
//! (RFC 3841's `a`, `j` and `d`, RFC 8224's `y`) is that header: a relayed
//! INFO carrying each under its compact form alone leaves with no point under
//! the long name, and a point removing the long names removes the lines.

use b2bua_harness::{B2buaScene, B2buaSut};
use scenario_harness::RunReport;
use sip_message::generators::InDialogMethod;

use super::{scene, Edit, Outbound, Rewrite, ANSWER, OFFER};

/// Each compact form, its long name, and the value the caller's INFO states.
const FORMS: [(&str, &str, &str); 4] = [
    ("a", "Accept-Contact", "*;audio"),
    ("j", "Reject-Contact", "*;video"),
    ("d", "Request-Disposition", "proxy"),
    ("y", "Identity", "e30.e30.c2ln;info=<https://cert.example.org/a.cer>"),
];

/// Every long name of [`FORMS`] removed from each INFO.
fn removing_the_long_names(out: &Outbound<'_>) -> Rewrite {
    if out.sent.method != "INFO" || out.sent.status.is_some() {
        return Rewrite::default();
    }
    let edits = FORMS.iter().map(|(_, long, _)| Edit::remove(*long)).collect();
    Rewrite { edits, notes: Vec::new() }
}

/// An answered call whose caller sends one INFO carrying each of [`FORMS`]
/// under its compact form, then ends; the head lines of the INFO the caller
/// sent and of the one the callee received.
async fn relayed_info(s: B2buaScene) -> (Vec<String>, Vec<String>) {
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut info = FORMS
        .iter()
        .fold(alice_dialog.send_request(InDialogMethod::Info), |info, (compact, _, value)| {
            info.with_header(compact, value)
        })
        .with_body("application/x-info", b"a".to_vec())
        .send()
        .await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;

    let mut bye = alice_dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    (info_head(&report, alice, b2bua), info_head(&report, b2bua, bob))
}

/// The head lines of the one INFO `from` sent `to`.
fn info_head(
    report: &RunReport,
    from: std::net::SocketAddr,
    to: std::net::SocketAddr,
) -> Vec<String> {
    let infos: Vec<Vec<String>> = report
        .entries()
        .iter()
        .filter(|e| e.from == from && e.to == to && e.raw.starts_with(b"INFO "))
        .map(|e| {
            let text = String::from_utf8_lossy(&e.raw).into_owned();
            let head = text.split("\r\n\r\n").next().unwrap_or_default().to_string();
            head.split("\r\n").map(str::to_string).collect()
        })
        .collect();
    assert_eq!(infos.len(), 1, "one INFO from {from} to {to}");
    infos.into_iter().next().unwrap_or_default()
}

/// The caller's INFO names each header by its compact form alone.
fn assert_sent_compact(head: &[String]) {
    for (compact, long, value) in FORMS {
        assert!(head.contains(&format!("{compact}: {value}")), "the caller sends `{compact}:`");
        assert!(!head.iter().any(|l| l.starts_with(&format!("{long}:"))), "no `{long}:` sent");
    }
}

/// With no point, each header crosses under its long name, its value as
/// sent, and no line under the compact form.
#[tokio::test(start_paused = true)]
async fn a_compact_form_of_an_extension_header_crosses_under_its_long_name() {
    let s = B2buaScene::with_b2bua("rewrite-point-compact-unpointed", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
    })
    .await;
    let (sent, received) = relayed_info(s).await;
    assert_sent_compact(&sent);
    for (compact, long, value) in FORMS {
        assert!(received.contains(&format!("{long}: {value}")), "`{long}:` relayed: {received:?}");
        let compact_line = format!("{compact}:");
        assert!(!received.iter().any(|l| l.starts_with(&compact_line)), "no `{compact}:` relayed");
    }
}

/// A point removing each header by its long name removes the line the caller
/// sent under the compact form.
#[tokio::test(start_paused = true)]
async fn a_point_removing_the_long_name_removes_the_compact_line() {
    let s = scene("rewrite-point-compact-removed", removing_the_long_names).await;
    let (sent, received) = relayed_info(s).await;
    assert_sent_compact(&sent);
    for (compact, long, value) in FORMS {
        let carries = |l: &String| l.ends_with(value) || l.starts_with(&format!("{compact}:"));
        assert!(!received.iter().any(carries), "`{long}` removed: {received:?}");
    }
}
