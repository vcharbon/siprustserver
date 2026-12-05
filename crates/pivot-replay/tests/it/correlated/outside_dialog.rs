//! A request on a Call-ID no dialog holds, sent by the system to the lane's
//! fixed called address: bearing a running cell's key, it is that cell's to
//! judge.

use super::*;

/// An OPTIONS outside any dialog the system sends the called address for
/// the number `user`: a Call-ID of its own, its To and Request-URI that
/// number, its one Via the probe at `via`, so an answer comes back to it.
fn options_to(user: &str, called: SocketAddr, via: SocketAddr) -> Vec<u8> {
    format!(
        "OPTIONS sip:{user}@{called} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-options-{user}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:prober@{via}>;tag=options-{user}\r\nTo: <sip:{user}@{called}>\r\n\
         Call-ID: options-{user}@{}\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
        via.ip()
    )
    .into_bytes()
}

/// Once the system ACKed the answer of the call to `user` (its BYE comes
/// 200 ms later), the probe sends [`options_to`] `user`, then, once its
/// answer came, the same OPTIONS again where `again`.
fn options_mid_call(
    user: &'static str,
    again: bool,
) -> impl Fn(&Probe, &RecordingSignalingNetwork) + Sync {
    move |probe, wire| {
        while !probe.stopped() {
            if last_on(wire, probe.called, "ACK", user).is_some() {
                let options = options_to(user, probe.called, probe.addr());
                probe.send(&options);
                if again {
                    probe.await_answers(1);
                    probe.send(&options);
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// `alice-dials-a-number` written under `dir`, its called endpoint holding a
/// `background` policy that answers each OPTIONS 200 and wants one at least.
fn answering_options(dir: &Path) -> PathBuf {
    let from = fixture("alice-dials-a-number");
    let case = dir.join("answering-options");
    std::fs::create_dir_all(case.join("resources")).expect("the case's directory");
    for resource in ["offer.sdp", "answer.sdp"] {
        let (source, copy) = (from.join("resources").join(resource), case.join("resources"));
        std::fs::copy(source, copy.join(resource)).expect("a resource");
    }
    let text = std::fs::read_to_string(from.join("scenario.json")).expect("the fixture");
    let mut document: serde_json::Value = serde_json::from_str(&text).expect("its JSON");
    let actors = document["actors"].as_array_mut().expect("its actors");
    let callee = actors.iter_mut().find(|a| a["id"] == "callee").expect("its called actor");
    callee["background"] = serde_json::json!([{
        "count": { "at_least": 1 },
        "match": { "method": "OPTIONS" },
        "respond": { "status": 200 }
    }]);
    std::fs::write(case.join("scenario.json"), document.to_string()).expect("the case");
    case
}

/// An OPTIONS outside any dialog bearing the number the first cell dialled,
/// sent in that cell's window, reaches the cell holding the key: a request
/// its call does not expect, it fails that cell and no other, and nothing is
/// logged as correlated to no cell.
#[test]
fn a_request_outside_any_dialog_bearing_a_cells_key_in_its_window_fails_that_cell_alone() {
    let (ran, _) = run_scripted(
        "correlated-options-window",
        serde_json::json!({ "strategy": "to-user" }),
        &numbered(["5550171", "5550172", "5550173"]),
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |line, probe, _| {
            if is_line_of(line, "settled", 0) {
                probe.send(&options_to("5550171", probe.called, probe.addr()));
            }
        },
    );

    assert_eq!([ran.exit_of(0), ran.exit_of(1), ran.exit_of(2)], [1, 0, 0], "{}", ran.stderr);
    assert!(ran.first_at(0, "unattributed", "in", "OPTIONS ").is_some(), "{}", ran.stderr);
    assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
}

/// The same OPTIONS sent mid-call, between the system's ACK and its BYE,
/// fails that cell and no other.
#[test]
fn a_request_outside_any_dialog_bearing_a_cells_key_mid_call_fails_that_cell_alone() {
    let (ran, _) = run_driven(
        "correlated-options-mid-call",
        serde_json::json!({ "strategy": "to-user" }),
        &numbered(["5550181", "5550182", "5550183"]),
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |_, _, _| {},
        &options_mid_call("5550181", false),
    );

    assert_eq!([ran.exit_of(0), ran.exit_of(1), ran.exit_of(2)], [1, 0, 0], "{}", ran.stderr);
    let options = ran.first_at(0, "unattributed", "in", "OPTIONS ").expect("the OPTIONS");
    let bye = ran.first_at(0, "B", "in", "BYE ").expect("the system's BYE");
    assert!(options < bye, "the OPTIONS at {options} µs, the BYE at {bye} µs");
    assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
}

/// A case whose called endpoint states a `background` policy for OPTIONS
/// sees the system's OPTIONS bearing its cell's key, mid-call: the policy
/// answers it 200; the same OPTIONS sent again reaches the same cell, which
/// records it as the retransmission it absorbs; and every cell passes.
#[test]
fn a_background_policy_on_a_called_endpoint_answers_a_request_bearing_its_cells_key() {
    let cells = [
        Cell {
            case: answering_options(&scratch("correlated-background-case")),
            callee: Some("5550191"),
        },
        Cell::of("alice-dials-a-number", Some("5550192")),
        Cell::of("alice-dials-a-number", Some("5550193")),
    ];
    let (ran, answers) = run_driven(
        "correlated-background",
        serde_json::json!({ "strategy": "to-user" }),
        &cells,
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |_, _, _| {},
        &options_mid_call("5550191", true),
    );

    assert_eq!([ran.exit_of(0), ran.exit_of(1), ran.exit_of(2)], [0, 0, 0], "{}", ran.stderr);
    assert!(answered(&answers, "SIP/2.0 200 OK", "5550191") >= 1, "the policy's 200");
    assert_eq!(ran.recorded(0, "callee", "in", "OPTIONS ", "OPTIONS"), 1, "the policy's");
    assert_eq!(ran.recorded(0, "unattributed", "in", "OPTIONS ", "OPTIONS"), 1, "the repeat");
    assert!(!ran.stderr.contains("correlated to no cell"), "{}", ran.stderr);
}

/// An initial INVITE with no body the system sends the called address for
/// the number `user`, from the probe at `via`.
fn invite_to(user: &str, called: SocketAddr, via: SocketAddr) -> Vec<u8> {
    format!(
        "INVITE sip:{user}@{called} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-invite-{user}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:prober@{via}>;tag=invite-{user}\r\nTo: <sip:{user}@{called}>\r\n\
         Call-ID: invite-{user}@{}\r\nCSeq: 1 INVITE\r\nContact: <sip:prober@{via}>\r\n\
         Content-Length: 0\r\n\r\n",
        via.ip()
    )
    .into_bytes()
}

/// The value of the header `name` on `raw`.
fn header_of(raw: &[u8], name: &str) -> String {
    let text = String::from_utf8_lossy(raw);
    let prefix = format!("{name}:");
    let line = text.lines().find(|l| l.starts_with(&prefix)).expect("the header");
    line[prefix.len()..].trim().to_string()
}

/// The ACK of the non-2xx `refused` to `invite` (RFC 3261 §17.1.1.3): the
/// INVITE's Request-URI, Via, From, Call-ID and CSeq number, the final's To.
fn ack_of(invite: &[u8], refused: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(invite);
    let ruri = text.split(' ').nth(1).expect("its Request-URI");
    format!(
        "ACK {ruri} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 70\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\n\
         CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
        header_of(invite, "Via"),
        header_of(invite, "From"),
        header_of(refused, "To"),
        header_of(invite, "Call-ID"),
    )
    .into_bytes()
}

/// An INVITE dialling a number no cell holds is correlated to no cell: the
/// multiplexer answers it 404 as a UA that knows no such user would, the
/// batch logs it with its key, the system's ACK of the 404 draws nothing and
/// is logged too, and each cell's exit is its own call's.
#[test]
fn an_invite_dialling_a_number_no_cell_holds_draws_a_404_and_is_logged_failing_nothing() {
    let (ran, answers) = run_scripted(
        "correlated-unheld-number",
        serde_json::json!({ "strategy": "to-user" }),
        &numbered(["5550211", "5550212", "5550213"]),
        Pace::AllAtOnce,
        System::DialsTheAddress,
        &mut |line, probe, _| {
            if is_line_of(line, "settled", 0) {
                let invite = invite_to("5550219", probe.called, probe.addr());
                probe.send(&invite);
                probe.await_answers(1);
                if let Some(refused) = probe.answers().first() {
                    probe.send(&ack_of(&invite, refused));
                }
            }
        },
    );

    assert_eq!(ran.exits(), [0, 0, 0], "{}", ran.stderr);
    assert_eq!(answered(&answers, "SIP/2.0 404 Not Found", "5550219"), 1, "{}", ran.stderr);
    assert_eq!(answers.len(), 1, "the ACK draws nothing");
    for logged in ["(unknown_token), key 5550219: INVITE ", "(stray), key 5550219: ACK "] {
        assert!(ran.stderr.contains(&format!("correlated to no cell {logged}")), "{}", ran.stderr);
    }
}
