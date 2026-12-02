//! The relay's callback address on the wire: a port given one states it on
//! both requests of every opening and on every far address, so the relay
//! keeps it whatever message it holds last; a port given none states none.

use std::net::IpAddr;

use b2bua::anchor::{AnchorCommand, AnchorPort, AnchorSideId, Direction, Far, Open};
use media_relay_rtpengine::Settings;

use crate::relay::{at, described, Bench, Received, BIND, CONTROL, MEDIA, OK};

const SESSION: &str = "example-1";

fn settings() -> Settings {
    Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA)
}

/// An opening of [`SESSION`] and a far address of each side, answered; the
/// four requests in order.
async fn requests(bench: &Bench) -> Vec<Received> {
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    open.await.unwrap().unwrap();
    let mut sent = vec![offer, answer];
    for (side, rtp) in
        [(AnchorSideId::Callee, "203.0.113.9:4000"), (AnchorSideId::Caller, "203.0.113.8:5000")]
    {
        let far = AnchorCommand::Far(Far::new(SESSION, side, at(rtp), None, Direction::SendRecv));
        let port = bench.port.clone();
        let command = tokio::spawn(async move { port.send(&far).await });
        let request = bench.next().await;
        bench.reply(&request, OK).await;
        command.await.unwrap().unwrap();
        sent.push(request);
    }
    sent
}

#[tokio::test(start_paused = true)]
async fn every_offer_and_answer_states_the_callback_address() {
    let bench = Bench::with(settings().with_callback(IpAddr::from([192, 0, 2, 30]))).await;
    let sent = requests(&bench).await;
    let commands: Vec<String> = sent.iter().map(Received::command).collect();
    assert_eq!(commands, ["offer", "answer", "answer", "answer"]);
    for request in &sent {
        assert_eq!(request.text("xmlrpc-callback").as_deref(), Some("192.0.2.30"));
    }
}

#[tokio::test(start_paused = true)]
async fn an_ipv6_callback_address_is_stated_in_brackets() {
    let v6: IpAddr = "2001:db8::30".parse().unwrap();
    let bench = Bench::with(settings().with_callback(v6)).await;
    for request in requests(&bench).await {
        assert_eq!(request.text("xmlrpc-callback").as_deref(), Some("[2001:db8::30]"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_port_with_no_callback_address_states_none() {
    let bench = Bench::with(settings()).await;
    for request in requests(&bench).await {
        assert_eq!(request.text("xmlrpc-callback"), None, "{}", request.command());
    }
}

#[test]
fn an_unspecified_callback_address_is_refused() {
    let refused = settings().with_callback(IpAddr::from([0, 0, 0, 0])).refusal();
    assert_eq!(refused.as_deref(), Some("the callback address is unspecified"));
    let mapped: IpAddr = "::ffff:0.0.0.0".parse().unwrap();
    assert!(settings().with_callback(mapped).refusal().is_some());
}
