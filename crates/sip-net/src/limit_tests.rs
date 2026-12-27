//! What a limit may do to a message, and the rates supplied.

use std::time::Duration;

use tokio::time::advance;

use super::*;
use crate::stream::{Ends, TlsVersion};

fn peer(name: &str) -> PeerIdentity {
    let at = "192.0.2.1:5061".parse().expect("an address");
    PeerIdentity {
        name: PeerName::new(name).expect("a name"),
        certificate: None,
        ends: Ends { local: at, peer: at },
        version: TlsVersion::V1_3,
    }
}

fn request<'a>(peer: &'a PeerIdentity, method: &str) -> PeerMessage<'a> {
    PeerMessage {
        sender: Sender::Named(peer),
        transport: Transport::Tls,
        kind: MessageKind::of_method(method),
        len: 400,
        opens_a_call: method == "INVITE",
        is_emergency: false,
    }
}

struct Always(LimitVerdict);

impl MessageLimit for Always {
    fn judge(&self, _: &PeerMessage<'_>) -> LimitVerdict {
        self.0
    }
}

struct Faulty;

impl MessageLimit for Faulty {
    fn judge(&self, _: &PeerMessage<'_>) -> LimitVerdict {
        panic!("a fault of the limit");
    }
}

#[test]
fn what_ends_or_completes_something_is_never_refused_nor_is_an_emergency_call() {
    let (box_a, traffic) = (peer("a"), Traffic::default());
    let refuse = Always(LimitVerdict::Refuse);
    for method in ["INVITE", "UPDATE", "INFO", "OPTIONS", "REFER", "REGISTER", "x-new"] {
        let judged = judge(&refuse, &request(&box_a, method), &traffic);
        assert_eq!(judged, LimitVerdict::Refuse, "{method}");
    }
    for method in ["BYE", "CANCEL", "ACK", "PRACK"] {
        let judged = judge(&refuse, &request(&box_a, method), &traffic);
        assert_eq!(judged, LimitVerdict::Pass, "{method}");
    }
    let answer = PeerMessage {
        kind: MessageKind::of_written(b"SIP/2.0 200 OK"),
        ..request(&box_a, "INVITE")
    };
    assert_eq!(judge(&refuse, &answer, &traffic), LimitVerdict::Pass);
    let emergency = PeerMessage { is_emergency: true, ..request(&box_a, "INVITE") };
    assert_eq!(judge(&refuse, &emergency, &traffic), LimitVerdict::Pass);
}

#[test]
fn a_connection_may_end_for_any_message() {
    let (box_a, traffic) = (peer("a"), Traffic::default());
    let close = Always(LimitVerdict::Close);
    assert_eq!(judge(&close, &request(&box_a, "BYE"), &traffic), LimitVerdict::Close);
}

/// The peer a connection is open to has a label, and each verdict but a pass is told
/// under it.
#[test]
fn each_verdict_is_counted_under_its_peer_and_a_fault_passes() {
    let (box_a, traffic) = (peer("a"), Traffic::default());
    let row = traffic.met(Some(&box_a.name));
    judge(&Always(LimitVerdict::Pass), &request(&box_a, "INVITE"), &traffic);
    assert!(!traffic.prometheus_text().contains("sip_net_message_limit_total{"));
    judge(&Always(LimitVerdict::Refuse), &request(&box_a, "INVITE"), &traffic);
    judge(&Always(LimitVerdict::Refuse), &request(&box_a, "BYE"), &traffic);
    judge(&Always(LimitVerdict::Close), &request(&box_a, "INFO"), &traffic);
    assert_eq!(judge(&Faulty, &request(&box_a, "INFO"), &traffic), LimitVerdict::Pass);
    let count = |over, method| row.over_limit(over, MessageKind::of_method(method));
    assert_eq!(
        [
            count(Over::Refused, "INVITE"),
            count(Over::Spared, "BYE"),
            count(Over::Closed, "INFO"),
            count(Over::Fault, "INFO"),
        ],
        [1; 4]
    );
    let text = traffic.prometheus_text();
    let told = r#"sip_net_message_limit_total{peer="a",verdict="spared",kind="BYE"} 1"#;
    assert!(text.contains(told), "{text}");
}

fn rate(per_second: u32, burst: u32) -> Rate {
    Rate { per_second, burst }
}

#[tokio::test(start_paused = true)]
async fn each_peer_has_rates_of_its_own() {
    let limit = PeerRates::new(rate(1, 2), rate(10, 5)).expect("rates");
    let (a, b) = (peer("a"), peer("b"));
    let invites = |from: &PeerIdentity, number: usize| -> Vec<LimitVerdict> {
        (0..number).map(|_| limit.judge(&request(from, "INVITE"))).collect()
    };
    use LimitVerdict::{Pass, Refuse};
    assert_eq!(invites(&a, 4), [Pass, Pass, Refuse, Refuse]);
    assert_eq!(limit.judge(&request(&a, "INFO")), Pass, "what is refused spends nothing");
    assert_eq!(invites(&b, 1), [Pass]);
    let infos: Vec<_> = (0..4).map(|_| limit.judge(&request(&a, "INFO"))).collect();
    assert_eq!(infos, [Pass, Pass, Refuse, Refuse], "five in all");
    advance(Duration::from_secs(1)).await;
    assert_eq!(invites(&a, 2), [Pass, Refuse], "one call a second");
}

/// Where nobody is authenticated a peer is its IP address, whatever port it writes from,
/// and shares nothing with a peer of a name there.
#[tokio::test(start_paused = true)]
async fn a_peer_nobody_authenticated_is_its_ip_address() {
    use LimitVerdict::{Pass, Refuse};
    let limit = PeerRates::new(rate(1, 1), rate(10, 5)).expect("rates");
    let a = peer("a");
    let from = |at: &str| {
        let sender = Sender::At(at.parse().expect("an address"));
        limit.judge(&PeerMessage { sender, transport: Transport::Tcp, ..request(&a, "INVITE") })
    };
    for (at, verdict) in [
        ("192.0.2.1:5060", Pass),
        ("192.0.2.1:40000", Refuse),
        ("[::ffff:192.0.2.1]:5060", Refuse),
        ("192.0.2.2:5060", Pass),
        ("[2001:db8::1]:5060", Pass),
        ("[2001:db8:1::1]:5060", Pass),
        ("[2001:db8::2]:5060", Refuse),
    ] {
        assert_eq!(from(at), verdict, "{at}");
    }
    assert_eq!(limit.judge(&request(&a, "INVITE")), Pass, "the name's own rate");
}

/// The rates of a host that states none: a flood of what is never refused ends.
#[tokio::test(start_paused = true)]
async fn the_default_rates_hold_calls_then_messages_then_the_connection() {
    use LimitVerdict::{Close, Pass, Refuse};
    let (limit, a) = (PeerRates::default(), peer("a"));
    let passed = |method: &str| {
        (0..20_000).take_while(|_| limit.judge(&request(&a, method)) == Pass).count()
    };
    assert_eq!((passed("INVITE"), passed("INFO")), (200, 1_800));
    let (box_a, traffic) = (peer("b"), Traffic::default());
    let acks =
        (0..20_000).take_while(|_| judge(&limit, &request(&box_a, "ACK"), &traffic) != Close);
    assert_eq!(acks.count(), 8_000);
    assert_eq!(limit.judge(&request(&box_a, "INFO")), Close);
    assert_eq!(limit.judge(&request(&a, "INVITE")), Refuse);
}

/// A call that one rate refuses costs the other nothing.
#[tokio::test(start_paused = true)]
async fn what_is_refused_spends_nothing_of_either_rate() {
    use LimitVerdict::{Pass, Refuse};
    let a = peer("a");
    let few_messages = PeerRates::new(rate(1, 2), rate(1_000, 1)).expect("rates");
    assert_eq!(few_messages.judge(&request(&a, "INFO")), Pass);
    for _ in 0..5 {
        assert_eq!(few_messages.judge(&request(&a, "INVITE")), Refuse);
    }
    for _ in 0..2 {
        advance(Duration::from_millis(10)).await;
        assert_eq!(few_messages.judge(&request(&a, "INVITE")), Pass);
    }
}

/// What is never refused is bounded all the same, where the operator says so.
#[tokio::test(start_paused = true)]
async fn past_the_last_rate_the_connection_ends() {
    let limit = PeerRates::new(rate(1, 1), rate(1, 1)).expect("rates");
    let limit = limit.closing_past(rate(10, 50)).expect("a rate");
    let (box_a, traffic) = (peer("a"), Traffic::default());
    let judged: Vec<_> =
        (0..52).map(|_| judge(&limit, &request(&box_a, "BYE"), &traffic)).collect();
    assert!(judged[..50].iter().all(|one| *one == LimitVerdict::Pass));
    assert_eq!(judged[50..], [LimitVerdict::Close; 2]);
    assert!(PeerRates::new(rate(0, 1), rate(1, 1)).is_none());
    assert!(PeerRates::new(rate(1, 1), rate(1, 0)).is_none());
}
