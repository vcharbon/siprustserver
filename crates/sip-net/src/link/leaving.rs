//! How a worker that stops on purpose ends its links: it asks each proxy for no more with
//! an OPTIONS (RFC 3261 §11) that states so, on the link and about the link alone. The
//! proxy answers 200, writes what it was given before and closes its half of the
//! connection, so the worker reads it to its end and knows it has everything. Meanwhile it
//! may write on. What the proxy is given next waits unwritten until the worker closes the
//! other half, and then goes to the other owner of each call.

use std::net::SocketAddr;

use sip_message::generators::{
    generate_out_of_dialog_request, generate_response, GenerateOutOfDialogRequestOpts,
    GenerateResponseOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri, Via};
use sip_message::{Bytes, CustomParser, SipMessage, SipParser, SipStr, Transport};

use super::facts::{CameOn, GoesTo, Outside, Stated};
use crate::parse_guard::parse_datagram;

/// The OPTIONS by which the worker at `near` asks the proxy at `far` for no more on their
/// link, the `serial`th of that worker. `None` where its addresses make none.
pub(super) fn asks_for_no_more(
    outside: Outside,
    (near, far): (SocketAddr, SocketAddr),
    serial: u32,
) -> Option<Bytes> {
    let of = |at: SocketAddr| Uri::sip(SipStr::owned(&at.ip().to_string())).with_port(at.port());
    let id = format!("leaving-{serial}");
    let via = Via::over(Transport::Tcp, SipStr::owned(&near.ip().to_string()), near.port());
    let opts = GenerateOutOfDialogRequestOpts {
        request_uri: Some(of(far)),
        call_id: format!("{id}@{}", near.ip()),
        from: Some(header::From::from_uri(of(near)).with_tag(SipStr::owned(&id))),
        to: Some(header::To::from_uri(of(far))),
        cseq: 1,
        via: Some(via.with_branch(SipStr::owned(&format!("z9hG4bK-{id}")))),
        contact: Some(header::Contact::from_uri(of(near))),
        max_forwards: Some(0),
        ..Default::default()
    };
    let asked = generate_out_of_dialog_request(OutOfDialogMethod::Options, &opts).ok()?;
    GoesTo { outside, peer: None, leaving: true }.stamp(asked.image()).ok()
}

/// The proxy's answer to `asked`, which states `outside`. `None` where `asked` is no request.
pub(super) fn answers(outside: Outside, asked: &[u8]) -> Option<Bytes> {
    #[expect(clippy::disallowed_methods, reason = "a worker of this stack built it")]
    let parser = CustomParser::built();
    let parsed = parse_datagram(Bytes::copy_from_slice(asked), |raw| parser.parse_shared(raw));
    let SipMessage::Request(asked) = parsed.ok()?.ok()? else { return None };
    let opts = GenerateResponseOpts { to_tag: Some("link".into()), ..Default::default() };
    let answer = generate_response(&asked, 200, "OK", &opts).ok()?;
    CameOn { outside, peer: None, unreached: false, leaving: true }.stamp(answer.image()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_no_request_is_not_answered() {
        let outside = Outside {
            transport: Transport::Tcp,
            address: "198.51.100.1:5060".parse().expect("an address"),
        };
        for asked in
            ["", "\r\n\r\n", "OPTIONS sip:192.0.2.1 SIP/2.0\r\n\r\n", "SIP/2.0 200 OK\r\n\r\n"]
        {
            assert!(answers(outside, asked.as_bytes()).is_none(), "{asked:?}");
        }
    }

    #[test]
    fn a_worker_asks_with_an_options_and_is_answered_200_over_tcp_and_tls() {
        let at = |text: &str| text.parse::<SocketAddr>().expect("an address");
        for (near, far) in
            [("192.0.2.2:5060", "192.0.2.1:40000"), ("[2001:db8::2]:5060", "[2001:db8::1]:40000")]
        {
            for transport in [Transport::Tcp, Transport::Tls] {
                let outside = Outside { transport, address: at("198.51.100.1:5061") };
                let asked = asks_for_no_more(outside, (at(near), at(far)), 7).expect("asks");
                let (stated, asked) = GoesTo::take(&asked).expect("arrives");
                assert_eq!(stated, GoesTo { outside, peer: None, leaving: true });
                let answer = answers(outside, &asked).expect("is answered");
                let (stated, answer) = CameOn::take(&answer).expect("arrives");
                assert!(stated.leaving && !stated.unreached);
                let parser = CustomParser::new();
                let parsed = [&asked, &answer].map(|sip| parser.parse(sip).expect("is SIP"));
                let [SipMessage::Request(asked), SipMessage::Response(answer)] = parsed else {
                    panic!("a request and its answer")
                };
                assert_eq!((asked.method().as_str(), answer.status()), ("OPTIONS", 200));
                assert_eq!(asked.call_id(), answer.call_id());
            }
        }
    }
}
