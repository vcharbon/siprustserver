//! What the two ends of a link say to each other of the link itself: an OPTIONS (RFC 3261
//! §11) that states it ([`OfTheLink`]), and its 200.
//!
//! A worker that stops on purpose asks each proxy for no more. The proxy answers, writes
//! what it was given before and closes its half of the connection, so the worker reads it
//! to its end and knows it has everything. Meanwhile it may write on. What the proxy is
//! given next waits unwritten until the worker closes the other half, and then goes to the
//! other owner of each call.
//!
//! A proxy says that a connection opened at an outside address, as the network then leads
//! that address to it: the worker sends there from then on ([`Holder`](super::holder::Holder)).

use std::net::SocketAddr;
use std::time::Duration;

use sip_message::generators::{
    generate_out_of_dialog_request, generate_response, GenerateOutOfDialogRequestOpts,
    GenerateResponseOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri, Via};
use sip_message::{Bytes, CustomParser, SipMessage, SipParser, SipStr, Transport};

use super::facts::{CameOn, GoesTo, OfTheLink, Outside, Stated};
use crate::parse_guard::parse_datagram;

/// The OPTIONS by which the worker at `near` asks the proxy at `far` for no more on their
/// link, the `serial`th of that worker. `None` where its addresses make none.
pub(super) fn asks_for_no_more(
    outside: Outside,
    ends: (SocketAddr, SocketAddr),
    serial: u32,
) -> Option<Bytes> {
    let of_the_link = Some(OfTheLink::Leaving);
    let asked = options(ends, &format!("leaving-{serial}"), 1)?;
    GoesTo { outside, peer: None, of_the_link, handed: None }.stamp(&asked).ok()
}

/// The OPTIONS by which the proxy at the first of `ends` says to the worker at the other
/// that a connection opened at `outside`, `ago`: the `nth` it says on the link `serial`.
pub(super) fn holds(
    (outside, ago): (Outside, Duration),
    ends: (SocketAddr, SocketAddr),
    (serial, nth): (u32, u32),
) -> Option<Bytes> {
    let of_the_link = Some(OfTheLink::Held { ago });
    let said = options(ends, &format!("held-{serial}"), nth)?;
    CameOn { outside, peer: None, unreached: false, of_the_link, handed: None }.stamp(&said).ok()
}

/// An OPTIONS from the first address to the second, the `cseq`th of `id`.
fn options((near, far): (SocketAddr, SocketAddr), id: &str, cseq: u32) -> Option<Bytes> {
    let of = |at: SocketAddr| Uri::sip(SipStr::owned(&at.ip().to_string())).with_port(at.port());
    let via = Via::over(Transport::Tcp, SipStr::owned(&near.ip().to_string()), near.port());
    let opts = GenerateOutOfDialogRequestOpts {
        request_uri: Some(of(far)),
        call_id: format!("{id}@{}", near.ip()),
        from: Some(header::From::from_uri(of(near)).with_tag(SipStr::owned(id))),
        to: Some(header::To::from_uri(of(far))),
        cseq,
        via: Some(via.with_branch(SipStr::owned(&format!("z9hG4bK-{id}-{cseq}")))),
        contact: Some(header::Contact::from_uri(of(near))),
        max_forwards: Some(0),
        ..Default::default()
    };
    let asked = generate_out_of_dialog_request(OutOfDialogMethod::Options, &opts).ok()?;
    Some(Bytes::copy_from_slice(asked.image()))
}

/// The answer to `asked`, stating `stated`. `None` where `asked` is no request.
pub(super) fn answers(stated: &impl Stated, asked: &[u8]) -> Option<Bytes> {
    #[expect(clippy::disallowed_methods, reason = "the other end of this stack built it")]
    let parser = CustomParser::built();
    let parsed = parse_datagram(Bytes::copy_from_slice(asked), |raw| parser.parse_shared(raw));
    let SipMessage::Request(asked) = parsed.ok()?.ok()? else { return None };
    let opts = GenerateResponseOpts { to_tag: Some("link".into()), ..Default::default() };
    let answer = generate_response(&asked, 200, "OK", &opts).ok()?;
    stated.stamp(answer.image()).ok()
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
        let stated =
            GoesTo { outside, peer: None, of_the_link: Some(OfTheLink::Leaving), handed: None };
        for asked in
            ["", "\r\n\r\n", "OPTIONS sip:192.0.2.1 SIP/2.0\r\n\r\n", "SIP/2.0 200 OK\r\n\r\n"]
        {
            assert!(answers(&stated, asked.as_bytes()).is_none(), "{asked:?}");
        }
    }

    fn is_an_options_and_its_200((asked, answer): (&Bytes, &Bytes)) {
        let parser = CustomParser::new();
        let parsed = [asked, answer].map(|sip| parser.parse(sip).expect("is SIP"));
        let [SipMessage::Request(asked), SipMessage::Response(answer)] = parsed else {
            panic!("a request and its answer")
        };
        assert_eq!((asked.method().as_str(), answer.status()), ("OPTIONS", 200));
        assert_eq!(asked.call_id(), answer.call_id());
    }

    #[test]
    fn each_end_says_its_word_with_an_options_answered_200_over_tcp_and_tls() {
        let at = |text: &str| text.parse::<SocketAddr>().expect("an address");
        for (worker, proxy) in
            [("192.0.2.2:5060", "192.0.2.1:40000"), ("[2001:db8::2]:5060", "[2001:db8::1]:40000")]
        {
            for transport in [Transport::Tcp, Transport::Tls] {
                let outside = Outside { transport, address: at("198.51.100.1:5061") };
                let (worker, proxy) = (at(worker), at(proxy));
                let to_proxy =
                    |word| GoesTo { outside, peer: None, of_the_link: Some(word), handed: None };
                let to_worker = |word| CameOn {
                    outside,
                    peer: None,
                    unreached: false,
                    of_the_link: Some(word),
                    handed: None,
                };

                let asked = asks_for_no_more(outside, (worker, proxy), 7).expect("asks");
                let (stated, asked) = GoesTo::take(&asked).expect("arrives");
                assert_eq!(stated, to_proxy(OfTheLink::Leaving));
                let answer = answers(&to_worker(OfTheLink::Leaving), &asked).expect("is answered");
                let (stated, answer) = CameOn::take(&answer).expect("arrives");
                assert_eq!(stated, to_worker(OfTheLink::Leaving));
                is_an_options_and_its_200((&asked, &answer));

                let ago = Duration::from_millis(40);
                let word = OfTheLink::Held { ago };
                let said = holds((outside, ago), (proxy, worker), (7, 2)).expect("says");
                let (stated, said) = CameOn::take(&said).expect("arrives");
                assert_eq!(stated, to_worker(word));
                let answer = answers(&to_proxy(word), &said).expect("is answered");
                let (stated, answer) = GoesTo::take(&answer).expect("arrives");
                assert_eq!(stated, to_proxy(word));
                is_an_options_and_its_200((&said, &answer));
            }
        }
    }
}
