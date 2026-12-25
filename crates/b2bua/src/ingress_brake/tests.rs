use super::*;
use sip_ids::SigningKey;
use sip_message::SipParser;
use sip_txn::IdGen;

/// Every refusal the brake answered: first refusals and copies.
fn answered(counters: &IngressBrakeCounters) -> u64 {
    Class::ALL.iter().map(|&c| counters.refused(c)).sum::<u64>() + counters.refused_copies()
}

// ---- threshold arithmetic (floor(queue_max * pct / 100)) ----

#[test]
fn threshold_is_floor_of_queue_max_times_pct() {
    // The brake test's config: queue_max=5, pct=40 → floor(200/100)=2.
    let cfg = IngressBrakeConfig::by_depth(5, 40);
    assert_eq!(cfg.threshold(), 2);
    // Production-ish: queue_max=8192, pct=70 → floor(573440/100)=5734.
    let prod = IngressBrakeConfig { queue_max: 8192, ..cfg };
    let prod = IngressBrakeConfig { threshold_pct: 70, ..prod };
    assert_eq!(prod.threshold(), 5734);
    // pct=0 would brake from the first INVITE — only ever set deliberately;
    // the floor is exact.
    assert_eq!(IngressBrakeConfig { threshold_pct: 0, ..cfg }.threshold(), 0);
    assert_eq!(IngressBrakeConfig { threshold_pct: 100, ..cfg }.threshold(), 5);
}

// ---- classification fixtures ----

const B2BUA_IP: &str = "127.0.0.1";
const B2BUA_PORT: u16 = 5060;
const FLOODER_IP: &str = "10.0.0.1";
const FLOODER_PORT: u16 = 5555;

/// An INVITE. `to_tag` makes it in-dialog (a re-INVITE); `emergency` adds
/// the canonical `Resource-Priority` the brake bypasses on.
fn invite_buf(i: u32, emergency: bool, to_tag: Option<&str>) -> Vec<u8> {
    let to_param = to_tag.map(|t| format!(";tag={t}")).unwrap_or_default();
    let mut s = format!(
        "INVITE sip:bob@{B2BUA_IP}:{B2BUA_PORT} SIP/2.0\r\n\
Via: SIP/2.0/UDP {FLOODER_IP}:{FLOODER_PORT};branch=z9hG4bK-brake-{i}\r\n\
From: <sip:alice@flooder.test>;tag=alice-tag-{i}\r\n\
To: <sip:bob@b2bua.test>{to_param}\r\n\
Call-ID: brake-test-{i}@{FLOODER_IP}\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@{FLOODER_IP}:{FLOODER_PORT}>\r\n\
Max-Forwards: 70\r\n"
    );
    if emergency {
        s.push_str("Resource-Priority: esnet.0\r\n");
    }
    s.push_str("Content-Length: 0\r\n\r\n");
    s.into_bytes()
}

/// A new, non-emergency INVITE — the only class the brake refuses.
fn new_invite(i: u32) -> Vec<u8> {
    invite_buf(i, false, None)
}

/// `raw`, a request fixture, its Request-URI naming the call `c{i}`, as a
/// request of a call reaching the Contact the worker gave does.
fn naming_a_call(raw: &[u8], i: u32) -> Vec<u8> {
    let raw = std::str::from_utf8(raw).expect("utf-8");
    let ruri = format!("sip:bob@{B2BUA_IP}:{B2BUA_PORT}");
    raw.replacen(&format!("{ruri} SIP/2.0"), &format!("{ruri};callRef=c{i} SIP/2.0"), 1)
        .into_bytes()
}

/// A request of `method` inside a dialog the worker may never have had:
/// To-tagged, its Request-URI naming no call.
fn in_dialog_buf(method: &str, i: u32) -> Vec<u8> {
    format!(
        "{method} sip:bob@{B2BUA_IP}:{B2BUA_PORT} SIP/2.0\r\n\
Via: SIP/2.0/UDP {FLOODER_IP}:{FLOODER_PORT};branch=z9hG4bK-dlg-{i}\r\n\
From: <sip:alice@flooder.test>;tag=alice-tag-{i}\r\n\
To: <sip:bob@b2bua.test>;tag=bob-tag-{i}\r\n\
Call-ID: dlg-{i}@{FLOODER_IP}\r\n\
CSeq: 2 {method}\r\n\
Max-Forwards: 70\r\n\
Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A CANCEL of [`new_invite`]`(i)`.
fn cancel_buf(i: u32) -> Vec<u8> {
    format!(
        "CANCEL sip:bob@{B2BUA_IP}:{B2BUA_PORT} SIP/2.0\r\n\
Via: SIP/2.0/UDP {FLOODER_IP}:{FLOODER_PORT};branch=z9hG4bK-brake-{i}\r\n\
From: <sip:alice@flooder.test>;tag=alice-tag-{i}\r\n\
To: <sip:bob@b2bua.test>\r\n\
Call-ID: brake-test-{i}@{FLOODER_IP}\r\n\
CSeq: 1 CANCEL\r\n\
Max-Forwards: 70\r\n\
Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn options_buf(i: u32) -> Vec<u8> {
    format!(
        "OPTIONS sip:bob@{B2BUA_IP}:{B2BUA_PORT} SIP/2.0\r\n\
Via: SIP/2.0/UDP {FLOODER_IP}:{FLOODER_PORT};branch=z9hG4bK-opts-{i}\r\n\
From: <sip:alice@flooder.test>;tag=opt-{i}\r\n\
To: <sip:bob@b2bua.test>\r\n\
Call-ID: opts-{i}@{FLOODER_IP}\r\n\
CSeq: 1 OPTIONS\r\n\
Max-Forwards: 70\r\n\
Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The cluster key the brake under test verifies a probe's signature with.
fn probe_key() -> SigningKey {
    SigningKey::new(&[0x5a; 32]).expect("a 32-byte key")
}

/// [`options_buf`] signed as a liveness probe under [`probe_key`].
fn probe_buf(i: u32) -> Vec<u8> {
    let call_id = format!("opts-{i}@{FLOODER_IP}");
    let signature = sip_txn::probe_signature_value(&probe_key(), &call_id);
    let options = String::from_utf8(options_buf(i)).expect("utf-8 fixture");
    let (head, tail) = options.split_once("Content-Length").expect("a Content-Length line");
    format!(
        "{head}{}: {signature}\r\nContent-Length{tail}",
        sip_message::probe_signature::X_PROBE_SIGNATURE
    )
    .into_bytes()
}

fn response_buf() -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\n\
Via: SIP/2.0/UDP {FLOODER_IP}:{FLOODER_PORT};branch=z9hG4bK-resp\r\n\
From: <sip:alice@flooder.test>;tag=alice-tag-r\r\n\
To: <sip:bob@b2bua.test>;tag=bob-tag-r\r\n\
Call-ID: resp@{FLOODER_IP}\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A brake hook judging a datagram's bytes as they arrive at a queue of the
/// given depth, whose oldest datagram arrived just now.
type OnBytes = Box<dyn Fn(&[u8], std::net::SocketAddr, usize) -> PreIngressAction>;

/// A brake hook judging a datagram's bytes as they arrive at a queue under
/// the given load.
type OnLoad = Box<dyn Fn(&[u8], std::net::SocketAddr, QueueLoad) -> PreIngressAction>;

/// Brake hook under test: threshold 2, refusing with `refusals`.
fn brake_under_load(refusals: Refusals) -> (OnLoad, IngressBrakeCounters) {
    let counters = IngressBrakeCounters::new();
    let cfg = IngressBrakeConfig::by_depth(5, 40);
    let hook = build_ingress_brake_hook(
        cfg,
        counters.clone(),
        refusals,
        CustomParser::new(),
        Some(probe_key()),
    );
    let on_load: OnLoad = Box::new(move |raw, src, load| {
        hook(&mut Arrival::new(sip_message::Bytes::copy_from_slice(raw)), src, load)
    });
    (on_load, counters)
}

/// [`brake_under_load`], read by depth alone.
fn brake_over(refusals: Refusals) -> (OnBytes, IngressBrakeCounters) {
    let (hook, counters) = brake_under_load(refusals);
    (Box::new(move |raw, src, depth| hook(raw, src, QueueLoad::at_depth(depth))), counters)
}

/// The worker's refusals.
fn refusals() -> Refusals {
    Refusals::new(64, &IdGen::seeded(1))
}

/// Brake hook under test: threshold 2.
fn brake() -> (OnBytes, IngressBrakeCounters) {
    brake_over(refusals())
}

fn parsed(raw: &[u8]) -> sip_message::SipRequest {
    match CustomParser::new().parse(raw).expect("fixture parses") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("expected a request"),
    }
}

fn src() -> std::net::SocketAddr {
    format!("{FLOODER_IP}:{FLOODER_PORT}").parse().unwrap()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn status_line(buf: &[u8]) -> &[u8] {
    match buf.windows(2).position(|w| w == b"\r\n") {
        Some(end) => &buf[..end],
        None => buf,
    }
}

#[test]
fn new_non_emergency_invites_past_the_threshold_are_rejected() {
    let (hook, counters) = brake();
    let flood = 10usize;
    let mut rejects = 0usize;
    for i in 0..flood {
        // Undrained queue: depth equals the count already accepted (0,1,2,2…).
        let depth = i.min(2);
        match hook(&new_invite(i as u32), src(), depth) {
            PreIngressAction::Reply { datagram: resp, .. } => {
                rejects += 1;
                assert_eq!(status_line(&resp), b"SIP/2.0 503 Service Unavailable");
                assert!(
                    find(&resp, b"Retry-After:").is_none(),
                    "a new-call reject carries no Retry-After; got {:?}",
                    String::from_utf8_lossy(&resp)
                );
                assert!(
                    find(&resp, b"Reason:").is_none(),
                    "a new-call reject carries no Reason; got {:?}",
                    String::from_utf8_lossy(&resp)
                );
            }
            PreIngressAction::Accept => {
                assert!(i < 2, "INVITE {i} below threshold must be accepted");
            }
            PreIngressAction::Drop | PreIngressAction::Close => {
                panic!("brake never silently drops")
            }
            PreIngressAction::AcceptAhead => panic!("an INVITE is never queued ahead"),
        }
    }
    assert_eq!(rejects, flood - 2);
    assert_eq!(counters.refused(Class::Normal), (flood - 2) as u64);
    assert_eq!(counters.refused_copies(), 0);
}

/// Every copy of a refused INVITE is answered, the first counted as a new
/// call refused, each later one as a copy.
#[test]
fn a_retransmitted_invite_is_one_new_call_shed() {
    let (hook, counters) = brake();
    for _ in 0..3 {
        assert!(matches!(hook(&new_invite(7), src(), 2), PreIngressAction::Reply { .. }));
    }
    assert!(matches!(hook(&new_invite(8), src(), 2), PreIngressAction::Reply { .. }));
    assert_eq!(answered(&counters), 4);
    assert_eq!(counters.refused(Class::Normal), 2);
    assert_eq!(counters.refused_copies(), 2, "each retransmission is a copy");
}

/// A copy of a shed INVITE that arrives below the threshold draws the same
/// 503 and is not a new call; any other INVITE below it passes.
#[test]
fn a_shed_invite_copy_below_the_threshold_is_shed_again() {
    let (hook, counters) = brake();
    let PreIngressAction::Reply { datagram: first, .. } = hook(&new_invite(7), src(), 2) else {
        panic!("above the threshold a new INVITE is shed");
    };
    let PreIngressAction::Reply { datagram: again, .. } = hook(&new_invite(7), src(), 0) else {
        panic!("a copy of a shed INVITE is shed below the threshold too");
    };
    assert_eq!(first, again, "the same request draws the same 503 (RFC 3261 §8.2.7)");
    assert!(matches!(hook(&new_invite(8), src(), 0), PreIngressAction::Accept));
    assert!(matches!(hook(&probe_buf(8), src(), 0), PreIngressAction::AcceptAhead));
    assert_eq!(answered(&counters), 2);
    assert_eq!(counters.refused(Class::Normal), 1);
}

/// The shared reject-new-call primitive tags To (RFC 3261 §8.2.6.2), so the
/// brake's 503 does too.
#[test]
fn the_reject_carries_a_to_tag() {
    let (hook, _counters) = brake();
    let PreIngressAction::Reply { datagram: resp, .. } = hook(&new_invite(0), src(), 2) else {
        panic!("a new non-emergency INVITE above threshold must be rejected");
    };
    let text = String::from_utf8(resp).expect("utf-8 reject");
    let to_line = text.lines().find(|l| l.starts_with("To:")).expect("a To line");
    assert!(to_line.contains(";tag="), "the brake's reject must tag To: {to_line}");
}

/// The brake answers without transaction state, so RFC 3261 §8.2.7 binds
/// it: a retransmitted INVITE draws the identical 503, same To-tag.
#[test]
fn a_retransmitted_invite_draws_the_identical_reject() {
    let (hook, counters) = brake();
    let invite = new_invite(4);
    let PreIngressAction::Reply { datagram: first, .. } = hook(&invite, src(), 2) else {
        panic!("a new non-emergency INVITE above threshold must be rejected");
    };
    let PreIngressAction::Reply { datagram: again, .. } = hook(&invite, src(), 2) else {
        panic!("the retransmission must be rejected too");
    };
    assert_eq!(first, again, "a retransmission must draw a byte-identical 503");
    assert_eq!(answered(&counters), 2);
}

#[test]
fn emergency_invites_bypass_the_brake_even_above_the_threshold() {
    let (hook, counters) = brake();
    assert_eq!(hook(&new_invite(0), src(), 0), PreIngressAction::Accept);
    assert_eq!(hook(&new_invite(1), src(), 1), PreIngressAction::Accept);
    // A non-emergency INVITE at depth 2 WOULD be rejected...
    assert!(matches!(hook(&new_invite(99), src(), 2), PreIngressAction::Reply { .. }));
    // ...but the emergency INVITE at the same depth is admitted.
    assert_eq!(
        hook(&invite_buf(2, true, None), src(), 2),
        PreIngressAction::Accept,
        "emergency INVITE must bypass the brake"
    );
    assert_eq!(answered(&counters), 1);
    assert_eq!(answered(&counters), 1);
    assert_eq!(counters.emergency_bypassed(), 1);
}

/// A re-INVITE names an existing dialog by its `To`-tag; the brake sheds new
/// calls only, so an established call is never disturbed by overload.
#[test]
fn in_dialog_reinvites_are_never_braked() {
    let (hook, counters) = brake();
    assert_eq!(
        hook(&naming_a_call(&invite_buf(7, false, Some("bob-tag-7")), 7), src(), 99),
        PreIngressAction::Accept,
        "a To-tagged INVITE of a call is in-dialog and must not be braked"
    );
    assert_eq!(answered(&counters), 0);
    assert_eq!(counters.emergency_bypassed(), 0);
}

#[test]
fn an_engaged_brake_drops_the_requests_that_name_no_call() {
    let (hook, counters) = brake();
    let reinvite = invite_buf(3, false, Some("bob-tag-3"));
    for (i, raw) in [in_dialog_buf("BYE", 1), in_dialog_buf("INFO", 2), reinvite].iter().enumerate()
    {
        assert_eq!(hook(raw, src(), 2), PreIngressAction::Drop, "a request naming no call");
        assert_eq!(counters.unattributed_dropped(), i as u64 + 1, "counted");
    }
    assert_eq!(hook(&in_dialog_buf("ACK", 7), src(), 2), PreIngressAction::Accept, "an ACK");
    let of_a_call = naming_a_call(&in_dialog_buf("BYE", 4), 4);
    assert_eq!(hook(&of_a_call, src(), 2), PreIngressAction::Accept, "a BYE naming its call");
    assert_eq!(hook(&cancel_buf(5), src(), 2), PreIngressAction::Accept, "a CANCEL");
    assert_eq!(hook(&probe_buf(6), src(), 2), PreIngressAction::AcceptAhead, "a probe");
    assert_eq!(counters.unattributed_dropped(), 3);
    assert_eq!(answered(&counters), 0, "nothing answered");
}

/// What came on a connection waits in the connection's own queue and is never
/// sent again: the engaged brake drops none of it.
#[test]
fn an_engaged_brake_drops_nothing_that_came_on_a_connection() {
    let counters = IngressBrakeCounters::new();
    let hook = build_ingress_brake_hook(
        IngressBrakeConfig::by_depth(5, 40),
        counters.clone(),
        refusals(),
        CustomParser::new(),
        Some(probe_key()),
    );
    let bye = sip_message::Bytes::from(in_dialog_buf("BYE", 1));
    let judge = |mut arrival: Arrival| hook(&mut arrival, src(), QueueLoad::at_depth(2));
    assert_eq!(
        judge(Arrival::on_connection(bye.clone(), sip_message::Transport::Tcp, None)),
        PreIngressAction::Accept
    );
    assert_eq!(counters.unattributed_dropped(), 0);
    assert_eq!(judge(Arrival::new(bye)), PreIngressAction::Drop);
}

/// An out-of-dialog OPTIONS signed with no key the worker holds is no probe:
/// below the threshold it waits its turn, and an engaged brake drops it as a
/// request naming no call.
#[test]
fn an_unsigned_options_waits_its_turn_and_an_engaged_brake_drops_it() {
    let (hook, counters) = brake();
    assert_eq!(hook(&options_buf(0), src(), 0), PreIngressAction::Accept, "below the threshold");
    assert_eq!(hook(&options_buf(1), src(), 2), PreIngressAction::Drop, "engaged");
    assert_eq!(counters.unattributed_dropped(), 1, "counted");
}

/// A worker holding no cluster key reads every out-of-dialog OPTIONS as a
/// probe, unsigned, signed or engaged alike; an in-dialog one waits its turn.
#[test]
fn a_keyless_brake_takes_every_out_of_dialog_options_ahead() {
    let counters = IngressBrakeCounters::new();
    let hook = build_ingress_brake_hook(
        IngressBrakeConfig::by_depth(5, 40),
        counters.clone(),
        refusals(),
        CustomParser::new(),
        None,
    );
    let judge = |raw: &[u8], depth: usize| {
        hook(
            &mut Arrival::new(sip_message::Bytes::copy_from_slice(raw)),
            src(),
            QueueLoad::at_depth(depth),
        )
    };
    for depth in [0, 2, 99] {
        assert_eq!(judge(&options_buf(0), depth), PreIngressAction::AcceptAhead, "{depth}");
        assert_eq!(judge(&probe_buf(1), depth), PreIngressAction::AcceptAhead, "{depth}");
        assert_eq!(judge(&in_dialog_options(2), depth), PreIngressAction::Accept, "{depth}");
    }
    assert_eq!(counters.unattributed_dropped(), 0, "none dropped");
}

#[test]
fn below_the_threshold_a_request_naming_no_call_is_accepted() {
    let (hook, counters) = brake();
    assert_eq!(hook(&in_dialog_buf("BYE", 1), src(), 1), PreIngressAction::Accept);
    assert_eq!(counters.unattributed_dropped(), 0);
}

#[test]
fn non_invite_requests_are_not_rejected_by_the_brake() {
    let (hook, counters) = brake();
    for i in 2..5u32 {
        assert!(matches!(hook(&new_invite(i), src(), 2), PreIngressAction::Reply { .. }));
    }
    assert_eq!(answered(&counters), 3);
    assert_eq!(
        hook(&probe_buf(0), src(), 2),
        PreIngressAction::AcceptAhead,
        "non-INVITE must not be rejected"
    );
    assert_eq!(answered(&counters), 3);
    assert_eq!(answered(&counters), 3);
}

#[test]
fn responses_are_accepted() {
    let (hook, counters) = brake();
    assert_eq!(hook(&response_buf(), src(), 99), PreIngressAction::Accept);
    assert_eq!(answered(&counters), 0);
}

#[test]
fn a_malformed_datagram_above_threshold_is_accepted() {
    let (hook, counters) = brake();
    // Looks like an INVITE but does not parse — the normal pipeline owns it.
    let junk =
        b"INVITE sip:x SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nGarbage"
            .to_vec();
    assert_eq!(hook(&junk, src(), 99), PreIngressAction::Accept);
    assert_eq!(answered(&counters), 0);
    assert_eq!(answered(&counters), 0);
}

/// Below the threshold the brake does not parse and never sheds — proved by
/// feeding it a buffer that would be rejected on sight above the threshold.
#[test]
fn below_the_threshold_nothing_is_braked() {
    let (hook, counters) = brake();
    assert_eq!(hook(&new_invite(0), src(), 0), PreIngressAction::Accept);
    assert_eq!(hook(&new_invite(1), src(), 1), PreIngressAction::Accept);
    assert_eq!(hook(&invite_buf(2, true, None), src(), 1), PreIngressAction::Accept);
    assert_eq!(answered(&counters), 0);
    assert_eq!(
        counters.emergency_bypassed(),
        0,
        "below threshold the brake does not classify, so nothing is counted"
    );
}

/// An INVITE another stage refused first draws the same bytes here, on
/// either side of the threshold, and is no new call shed by the brake.
#[test]
fn a_copy_refused_by_another_stage_draws_its_refusal() {
    let refusals = refusals();
    let (hook, counters) = brake_over(refusals.clone());
    let invite = new_invite(7);
    assert!(matches!(
        refusals.memo().refuse(&parsed(&invite), None),
        Memo::Refused { first: true }
    ));
    let expected = serialize(&SipMessage::Response(
        refusals.memo().answer(&parsed(&invite)).expect("a refusal"),
    ));
    assert_eq!(
        hook(&invite, src(), 0),
        PreIngressAction::Reply { datagram: expected.clone(), to: src() }
    );
    assert_eq!(hook(&invite, src(), 2), PreIngressAction::Reply { datagram: expected, to: src() });
    assert_eq!(answered(&counters), 2);
    assert_eq!(counters.refused(Class::Normal), 0);
}

/// A copy of an emergency INVITE another stage refused draws that refusal
/// above the threshold too: it is a repeat, not a bypass.
#[test]
fn a_copy_of_a_refused_emergency_invite_is_repeated_not_bypassed() {
    let refusals = refusals();
    let (hook, counters) = brake_over(refusals.clone());
    let invite = invite_buf(3, true, None);
    assert!(matches!(
        refusals.memo().refuse(&parsed(&invite), None),
        Memo::Refused { first: true }
    ));
    assert!(matches!(hook(&invite, src(), 2), PreIngressAction::Reply { .. }));
    assert_eq!(counters.emergency_bypassed(), 0);
    assert_eq!(counters.refused(Class::Normal), 0);
}

// ---- a caller behind a NAT (RFC 3261 §18.2.1/§18.2.2, RFC 3581 §4) ----

/// The datagram source of a caller whose Via names `10.0.0.5:5060`.
fn nat_source() -> std::net::SocketAddr {
    "192.0.2.2:40000".parse().unwrap()
}

/// INVITE `i` from behind the NAT, its Via carrying `via_tail`.
fn nat_invite(i: u32, via_tail: &str) -> Vec<u8> {
    String::from_utf8(new_invite(i))
        .expect("utf-8 fixture")
        .replace(
            &format!("Via: SIP/2.0/UDP {FLOODER_IP}:{FLOODER_PORT};branch=z9hG4bK-brake-{i}"),
            &format!("Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK-brake-{i}{via_tail}"),
        )
        .into_bytes()
}

/// Above the threshold, an INVITE asking `rport` draws a 503 that echoes
/// `rport=<source port>` and `received`, sent to the source.
#[test]
fn a_shed_invite_asking_rport_is_answered_at_its_source_echoing_it() {
    let (hook, _counters) = brake();
    let PreIngressAction::Reply { datagram, to } = hook(&nat_invite(1, ";rport"), nat_source(), 2)
    else {
        panic!("a new INVITE above the threshold is shed");
    };
    assert_eq!(to, nat_source(), "§18.2.2 with RFC 3581 §4: the source");
    assert!(
        find(&datagram, b"branch=z9hG4bK-brake-1;rport=40000;received=192.0.2.2\r\n").is_some(),
        "the 503 echoes the stamp: {}",
        String::from_utf8_lossy(&datagram)
    );
}

/// A copy of an INVITE the transaction layer refused, from a host other
/// than its sent-by and without `rport`, draws from the brake the very
/// refusal the transaction layer composes from the stamped request, sent
/// where the transaction layer sends it: `received` at the sent-by port.
#[test]
fn a_refused_copy_is_answered_where_and_as_the_transaction_layer_answers_it() {
    let refusals = refusals();
    let (hook, _counters) = brake_over(refusals.clone());
    let invite = nat_invite(2, "");
    let stamped = sip_message::received::stamp_received(parsed(&invite), nat_source());
    assert!(matches!(
        refusals.memo().refuse(&stamped.request, None),
        Memo::Refused { first: true }
    ));
    let expected = serialize(&SipMessage::Response(
        refusals.memo().answer(&stamped.request).expect("a refusal"),
    ));
    let reply = hook(&invite, nat_source(), 0);
    let at = "192.0.2.2:5060".parse().unwrap();
    assert_eq!(stamped.destination, at);
    assert_eq!(reply, PreIngressAction::Reply { datagram: expected, to: at });
}

/// A shallow queue whose oldest datagram has waited `wait_ms`.
fn waited(wait_ms: u64) -> QueueLoad {
    QueueLoad { depth: 1, wait: std::time::Duration::from_millis(wait_ms) }
}

/// The brake judges no wait by itself: under its depth threshold and with
/// the gate accepting, a new INVITE behind a queue whose oldest datagram has
/// waited long is queued. The gate reads that wait, across readings.
#[test]
fn a_queue_that_waited_refuses_nothing_while_the_gate_accepts() {
    let (hook, counters) = brake_under_load(refusals());
    let late = waited(5_000);
    assert_eq!(hook(&new_invite(0), src(), late), PreIngressAction::Accept);
    assert_eq!(hook(&invite_buf(1, true, None), src(), late), PreIngressAction::Accept);
    assert_eq!(answered(&counters), 0);
    assert_eq!(counters.emergency_bypassed(), 0);
}

/// An OPTIONS in a dialog: a call's keepalive, which waits its turn.
fn in_dialog_options(i: u32) -> Vec<u8> {
    let probe = String::from_utf8(options_buf(i)).expect("utf-8 fixture");
    let (head, rest) = probe.split_once("\r\nTo: ").expect("a To line");
    let (to, tail) = rest.split_once("\r\n").expect("the To line's end");
    naming_a_call(format!("{head}\r\nTo: {to};tag=bob-tag-{i}\r\n{tail}").as_bytes(), i)
}

/// A liveness probe (an OPTIONS outside any dialog, signed) is queued ahead of what
/// waits whatever the queue reads, an idle one included; an OPTIONS inside a
/// dialog waits its turn, whatever the queue reads.
#[test]
fn a_probe_is_always_queued_ahead_and_an_in_dialog_options_never() {
    let refusals = refusals();
    let (hook, counters) = brake_under_load(refusals.clone());
    for load in [QueueLoad::default(), waited(49), waited(5_000), QueueLoad::at_depth(99)] {
        assert_eq!(hook(&probe_buf(0), src(), load), PreIngressAction::AcceptAhead, "{load:?}");
        assert_eq!(hook(&in_dialog_options(1), src(), load), PreIngressAction::Accept, "{load:?}");
    }
    refusals.gate_refusing().store(true, Ordering::Relaxed);
    let idle = QueueLoad::default();
    assert_eq!(hook(&probe_buf(2), src(), idle), PreIngressAction::AcceptAhead);
    assert_eq!(hook(&in_dialog_options(3), src(), idle), PreIngressAction::Accept);
    assert_eq!(answered(&counters), 0);
}

/// While the event-queue gate refuses, the brake refuses a new normal INVITE
/// at an empty queue, admits an emergency one and a re-INVITE, and admits
/// new calls again when the gate does.
#[test]
fn the_gate_refusing_refuses_a_new_invite_at_an_empty_queue() {
    let refusals = refusals();
    let (hook, counters) = brake_under_load(refusals.clone());
    let idle = QueueLoad::default();
    assert_eq!(hook(&new_invite(0), src(), idle), PreIngressAction::Accept);

    refusals.gate_refusing().store(true, Ordering::Relaxed);
    assert!(matches!(hook(&new_invite(1), src(), idle), PreIngressAction::Reply { .. }));
    assert_eq!(hook(&invite_buf(2, true, None), src(), idle), PreIngressAction::Accept);
    assert_eq!(
        hook(&naming_a_call(&invite_buf(3, false, Some("bob-tag-3")), 3), src(), idle),
        PreIngressAction::Accept
    );
    assert_eq!(counters.gate_refused(Class::Normal), 1, "the gate's refusal, counted as its own");
    assert_eq!(counters.refused(Class::Normal), 0, "no refusal on the queue's depth");
    assert_eq!(counters.emergency_bypassed(), 0, "the queue was never at its threshold");
    assert!(matches!(
        hook(&new_invite(5), src(), QueueLoad::at_depth(2)),
        PreIngressAction::Reply { .. }
    ));
    assert_eq!(counters.refused(Class::Normal), 1, "at the threshold the refusal is the brake's");

    refusals.gate_refusing().store(false, Ordering::Relaxed);
    assert_eq!(hook(&new_invite(4), src(), idle), PreIngressAction::Accept);
    assert!(
        matches!(hook(&new_invite(1), src(), idle), PreIngressAction::Reply { .. }),
        "the refused INVITE's copy still draws its refusal"
    );
    assert_eq!(counters.refused_copies(), 1);
}
