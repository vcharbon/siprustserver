//! Every `sip-dns` integration test, in one binary (ADR-0030): the lookup against a
//! name server of the test on the loopback.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME, SRV};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use sip_dns::NameServers;
use sip_tls::{Answer, NameLookup, Service};
use tokio::net::UdpSocket;

/// What the server says of a question: a code, and the records of the answer with
/// their time to live.
type Says = fn(&str, RecordType) -> (ResponseCode, Vec<(u32, RData)>);

/// A name server that `says` its answers, and the questions it was asked.
async fn server(says: Says) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("binds");
    let (at, asked) = (socket.local_addr().expect("bound"), Arc::new(Mutex::new(Vec::new())));
    let heard = asked.clone();
    tokio::spawn(async move {
        let mut bytes = [0; 4_096];
        while let Ok((len, from)) = socket.recv_from(&mut bytes).await {
            let request = Message::from_vec(&bytes[..len]).expect("a question");
            let query = request.queries.first().expect("one").clone();
            let name = query.name().to_ascii().to_ascii_lowercase();
            heard.lock().unwrap().push(format!("{name} {}", query.query_type()));
            let (code, records) = says(&name, query.query_type());
            let mut told = Message::response(request.id, request.op_code);
            told.metadata.response_code = code;
            told.metadata.recursion_available = true;
            told.add_query(query.clone());
            for (ttl, data) in records {
                told.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
            }
            let _ = socket.send_to(&told.to_vec().expect("encodes"), from).await;
        }
    });
    (at, asked)
}

fn named(text: &str) -> Name {
    text.parse().expect("a name")
}

#[tokio::test]
async fn the_srv_records_of_a_name_are_told_and_serve_as_long_as_the_shortest() {
    let (at, asked) = server(|name, kind| {
        assert_eq!((name, kind), ("_sips._tcp.example.com.", RecordType::SRV));
        let one = |port, target| RData::SRV(SRV::new(10, 60, port, named(target)));
        let records = vec![(300, one(5061, "a.example.com.")), (120, one(5071, "."))];
        (ResponseCode::NoError, records)
    })
    .await;
    let names = NameServers::at(&[at]).expect("asks there");
    let told = names.services("_sips._tcp.example.com").await.expect("answers");
    let one =
        |port, target: &str| Service { priority: 10, weight: 60, port, target: target.into() };
    assert_eq!(told.records, [one(5061, "a.example.com"), one(5071, ".")]);
    assert_eq!(told.lasts, Duration::from_secs(120));
    names.services("_sips._tcp.example.com").await.expect("answers");
    assert_eq!(asked.lock().unwrap().len(), 2, "nothing is kept here");
}

#[tokio::test]
async fn the_addresses_of_both_families_are_told() {
    let (at, asked) = server(|_, kind| {
        let records = match kind {
            RecordType::A => vec![(60, RData::A(A::new(192, 0, 2, 5)))],
            RecordType::AAAA => {
                vec![(90, RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)))]
            }
            _ => Vec::new(),
        };
        (ResponseCode::NoError, records)
    })
    .await;
    let names = NameServers::at(&[at]).expect("asks there");
    let mut told = names.addresses("sip.example.com").await.expect("answers");
    told.records.sort();
    let both: [IpAddr; 2] = ["192.0.2.5".parse().unwrap(), "2001:db8::5".parse().unwrap()];
    assert_eq!(told, Answer { records: both.to_vec(), lasts: Duration::from_secs(60) });
    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(asked, ["sip.example.com. A", "sip.example.com. AAAA"], "of no other domain");
}

/// A server that fails says nothing of what the name has: taken for "it has none", a
/// failure of the SRV question would lead to another port.
#[tokio::test]
async fn a_name_with_none_is_told_from_a_server_that_fails() {
    let (at, _) = server(|name, _| match name {
        "gone.example.com." => (ResponseCode::NXDomain, Vec::new()),
        "empty.example.com." => (ResponseCode::NoError, Vec::new()),
        "refused.example.com." => (ResponseCode::Refused, Vec::new()),
        _ => (ResponseCode::ServFail, Vec::new()),
    })
    .await;
    let names = NameServers::at(&[at]).expect("asks there");
    for none in ["gone.example.com", "empty.example.com"] {
        let told = names.services(none).await.expect("answers");
        assert_eq!((told.records.len(), told.lasts), (0, Duration::ZERO), "{none}");
        assert_eq!(names.addresses(none).await.expect("answers").records.len(), 0, "{none}");
    }
    for failed in ["refused.example.com", "fails.example.com"] {
        names.services(failed).await.expect_err(failed);
        names.addresses(failed).await.expect_err(failed);
    }
    names.services("no name").await.expect_err("is no name");
}

/// An alias is no address of its own.
#[tokio::test]
async fn an_alias_is_followed_and_not_told() {
    let (at, _) = server(|_, kind| match kind {
        RecordType::A => {
            let alias = RData::CNAME(CNAME(named("alias.example.com.")));
            (ResponseCode::NoError, vec![(30, alias), (60, RData::A(A::new(192, 0, 2, 7)))])
        }
        _ => (ResponseCode::NoError, Vec::new()),
    })
    .await;
    let names = NameServers::at(&[at]).expect("asks there");
    let told = names.addresses("sip.example.com").await.expect("answers");
    assert_eq!(told.records, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_server_that_never_answers_fails_the_question_in_time() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("binds");
    let names = NameServers::at(&[silent.local_addr().unwrap()]).expect("asks there");
    let asked = names.services("_sips._tcp.example.com");
    let told = tokio::time::timeout(Duration::from_secs(5), asked).await;
    told.expect("within the time its caller gives").expect_err("no answer");
}
