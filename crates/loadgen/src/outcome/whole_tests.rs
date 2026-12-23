use std::path::PathBuf;

use serde_json::Value;

use super::*;

const CALLER: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.2:5070";
const SUT: &str = "192.0.2.9:5060";

/// The caller's INVITE, a multipart body with a part that is no UTF-8.
const INVITE: &[u8] = b"INVITE sip:15550100@192.0.2.9 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\r\n\
Call-ID: a@192.0.2.1\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@192.0.2.1:5060>\r\n\
Content-Type: multipart/mixed;boundary=bnd\r\n\
\r\n\
--bnd\r\n\
Content-Type: application/sdp\r\n\
\r\n\
v=0\r\n\
--bnd\r\n\
Content-Type: application/octet-stream\r\n\
\r\n\
\xff\x00\xfe\r\n\
--bnd--\r\n";

/// The SUT's INVITE to bob, on a Call-ID of its own, its head no UTF-8.
const RELAYED: &[u8] = b"INVITE sip:bob@192.0.2.2 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK2\r\n\
Call-ID: b@192.0.2.9\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:192.0.2.9:5060>\r\n\
Subject:\xe9t\xe9\r\n\
Content-Length: 0\r\n\r\n";

const RINGING: &[u8] = b"SIP/2.0 180 Ringing\r\n\
Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK2\r\n\
Call-ID: b@192.0.2.9\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n";

fn at(addr: &str) -> SocketAddr {
    addr.parse().unwrap()
}

fn caller() -> Lane {
    Lane::new(at(CALLER), Some("alice"), None)
}

fn bob() -> Lane {
    Lane::new(at(BOB), Some("bob"), Some("bob"))
}

/// The lines `told` makes the copy tap of one call write, every one stamped
/// 42 under a paused runtime.
fn lines_of(name: &str, told: impl FnOnce(&dyn CopyTap)) -> Vec<Value> {
    let name = format!("loadgen-whole-{name}-{}.jsonl", std::process::id());
    let file: PathBuf = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&file);
    let log = Arc::new(MessageLog::open(&file).expect("the log opens").whole());
    told(&*log.copy_tap(Clock::test_at(42)).expect("a whole log has a copy tap"));
    log.close();
    let text = std::fs::read_to_string(&file).expect("the log reads");
    let _ = std::fs::remove_file(&file);
    assert_eq!(log.dropped(), 0);
    text.lines().map(|l| serde_json::from_str(l).expect("a JSON line")).collect()
}

/// A line's leg, ends and fault.
fn told(line: &Value) -> [Option<&str>; 4] {
    ["leg", "src", "dst", "fault"].map(|k| line[k].as_str())
}

/// Every leg's line names the call by its caller's Call-ID, and gives back
/// the exact bytes: a multipart body with a binary part, a head no UTF-8.
#[tokio::test(start_paused = true)]
async fn each_leg_s_line_holds_the_exact_bytes_under_the_caller_s_call_id() {
    let lines = lines_of("bytes", |tap| {
        tap.sent(&caller(), &Datagram::sniff(INVITE), at(SUT), Fate::Delivered);
        tap.arrived(&bob(), &Datagram::sniff(RELAYED), at(SUT));
        tap.received(&bob(), &Datagram::sniff(RELAYED), at(SUT), Fate::Delivered);
    });
    assert_eq!(lines.len(), 2, "one line per datagram: {lines:?}");
    assert_eq!(told(&lines[0]), [Some("caller"), Some(CALLER), Some(SUT), None]);
    assert_eq!(told(&lines[1]), [Some("bob"), Some(SUT), Some(BOB), None]);
    for (line, raw) in lines.iter().zip([INVITE, RELAYED]) {
        assert_eq!((&line["call_id"], &line["t_ms"]), (&json!("a@192.0.2.1"), &json!(42)));
        let payload: Payload = serde_json::from_value(line.clone()).expect("a payload form");
        assert_eq!(payload.bytes().unwrap(), raw);
    }
}

/// A copy lost either way is `dropped`, a held one `late` as it leaves and
/// not before, a second departure of the same bytes `dup`.
#[tokio::test(start_paused = true)]
async fn the_network_s_faults_are_marked() {
    let lines = lines_of("faults", |tap| {
        let (invite, relayed) = (Datagram::sniff(INVITE), Datagram::sniff(RELAYED));
        let ringing = Datagram::sniff(RINGING);
        tap.sent(&caller(), &invite, at(SUT), Fate::Lost);
        tap.sent(&caller(), &invite, at(SUT), Fate::Delivered);
        tap.received(&bob(), &relayed, at(SUT), Fate::Lost);
        tap.sent(&bob(), &ringing, at(SUT), Fate::Held);
        tap.arrived(&bob(), &relayed, at(SUT));
        tap.departed(&bob(), &ringing, at(SUT));
        tap.departed(&bob(), &ringing, at(SUT));
    });
    let got: Vec<_> = lines.iter().map(told).collect();
    let line = |leg, src, dst, fault| [Some(leg), Some(src), Some(dst), fault];
    assert_eq!(
        got,
        [
            line("caller", CALLER, SUT, Some("dropped")),
            line("caller", CALLER, SUT, None),
            line("bob", SUT, BOB, Some("dropped")),
            line("bob", SUT, BOB, None),
            line("bob", BOB, SUT, Some("late")),
            line("bob", BOB, SUT, Some("dup")),
        ]
    );
}

/// A log takes one form: the whole one leaves the wire tap alone, the digest
/// one has no copy tap.
#[test]
fn a_log_writes_one_form() {
    let file = std::env::temp_dir().join(format!("loadgen-form-{}.jsonl", std::process::id()));
    let digest = Arc::new(MessageLog::open(&file).expect("the log opens"));
    assert!(digest.copy_tap(Clock::test_at(0)).is_none());
    let whole = Arc::new(MessageLog::open(&file).expect("the log opens").whole());
    let tap = whole.tap(Clock::test_at(0), Arc::new(|_, _, _, _| {}));
    tap(&caller(), at(SUT), Dir::Out, &Datagram::sniff(INVITE));
    whole.close();
    digest.close();
    let text = std::fs::read_to_string(&file).expect("the log reads");
    let _ = std::fs::remove_file(&file);
    assert_eq!(text, "", "no digest line in a whole log");
}
