use super::*;

const MESSAGE: &[u8] = b"OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nX-Note: \x00SL\x01\x03\r\n\r\n";

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

fn outside(transport: Transport) -> Outside {
    Outside { transport, address: at("192.0.2.1:5061") }
}

fn certificate(names: Vec<String>) -> PeerCertificate {
    PeerCertificate {
        authorities: vec!["root".into()],
        names,
        issuer: vec![0x30, 0, 0xff],
        serial: vec![1, 2],
        fingerprint: [7; 32],
    }
}

fn came_from(certificate: Option<PeerCertificate>) -> Facts {
    Facts::CameOn(CameOn {
        outside: outside(Transport::Tls),
        peer: Some(Arc::new(PeerIdentity {
            name: PeerName::new("one.example").expect("a name"),
            certificate,
            ends: Ends { local: at("192.0.2.1:5061"), peer: at("198.51.100.7:40312") },
            version: TlsVersion::V1_3,
        })),
    })
}

fn every_kind() -> Vec<(Facts, &'static [u8])> {
    let peer = PeerAt {
        name: PeerName::new("one.example").expect("a name"),
        last_at: Some(at("[2001:db8::7%3]:40312")),
    };
    let plain = CameOn { outside: outside(Transport::Tcp), peer: None };
    let to = |transport, peer| Facts::GoesTo(GoesTo { outside: outside(transport), peer });
    vec![
        (
            Facts::Greeting(Greeting {
                holds: vec![outside(Transport::Tcp), outside(Transport::Tls)],
            }),
            b"",
        ),
        (Facts::Welcome(Welcome { incarnation: "w0#2".into(), is_ready: true }), b""),
        (Facts::CameOn(plain), MESSAGE),
        (came_from(None), MESSAGE),
        (came_from(Some(certificate(vec!["a.example".into(), "\r\nVia: x".into()]))), MESSAGE),
        (to(Transport::Tcp, None), MESSAGE),
        (to(Transport::Tls, Some(peer)), MESSAGE),
    ]
}

fn opened(whole: &[u8], max_message: usize) -> Result<(Facts, Vec<u8>), BadEnvelope> {
    let (head, rest) = whole.split_first_chunk::<HEAD_BYTES>().ok_or(BadEnvelope::Mark)?;
    let head = Head::read(head, max_message)?;
    let (facts, message) = rest.split_at_checked(head.facts).ok_or(BadEnvelope::Facts)?;
    assert_eq!(message.len(), head.message, "both lengths are stated");
    Ok((head.facts_in(facts)?, message.to_vec()))
}

#[test]
fn an_envelope_gives_back_its_facts_and_its_message_byte_for_byte() {
    for (facts, message) in every_kind() {
        let whole = facts.around(message).expect("an envelope");
        assert_eq!(opened(&whole, MESSAGE.len()), Ok((facts, message.to_vec())));
    }
}

#[test]
fn facts_cut_anywhere_or_one_byte_longer_are_refused() {
    for (facts, message) in every_kind() {
        let whole = facts.around(message).expect("an envelope");
        let (head, rest) = whole.split_first_chunk::<HEAD_BYTES>().expect("a head");
        let head = Head::read(head, MESSAGE.len()).expect("a head");
        let written = &rest[..head.facts];
        for len in 0..written.len() {
            assert_eq!(head.facts_in(&written[..len]), Err(BadEnvelope::Facts), "{facts:?} {len}");
        }
        let longer = [written, &[0]].concat();
        assert_eq!(head.facts_in(&longer), Err(BadEnvelope::Facts), "{facts:?}");
    }
}

#[test]
fn a_head_is_refused_before_anything_it_announces_is_read() {
    let whole = every_kind()[2].0.around(MESSAGE).expect("an envelope");
    let head: [u8; HEAD_BYTES] = *whole.first_chunk().expect("a head");
    let with = |place: usize, byte: u8| {
        let mut head = head;
        head[place] = byte;
        Head::read(&head, MESSAGE.len())
    };
    assert_eq!(with(0, b'I'), Err(BadEnvelope::Mark), "bare SIP");
    assert_eq!(with(2, 2), Err(BadEnvelope::Mark), "another version");
    assert_eq!(with(3, 0), Err(BadEnvelope::Kind));
    assert_eq!(with(3, 5), Err(BadEnvelope::Kind));
    assert_eq!(with(3, 1), Err(BadEnvelope::TooLong), "a greeting carries no message");
    assert_eq!(with(4, 0xff), Err(BadEnvelope::TooLong), "facts");
    assert_eq!(with(8, 0xff), Err(BadEnvelope::TooLong), "message");
    assert_eq!(Head::read(&head, MESSAGE.len() - 1), Err(BadEnvelope::TooLong));
}

#[test]
fn a_peer_is_named_over_tls_and_only_there() {
    let Facts::CameOn(tls) = came_from(None) else { panic!("came on a connection") };
    let unnamed = CameOn { peer: None, ..tls.clone() };
    let over_tcp = CameOn { outside: outside(Transport::Tcp), ..tls.clone() };
    for unsound in [unnamed, over_tcp] {
        assert_eq!(Facts::CameOn(unsound).around(MESSAGE), Err(BadEnvelope::Facts));
    }
    let whole = Facts::CameOn(tls).around(MESSAGE).expect("an envelope");
    for transport in [0, 1, 3] {
        let mut forged = whole.to_vec();
        forged[HEAD_BYTES] = transport;
        assert_eq!(opened(&forged, MESSAGE.len()), Err(BadEnvelope::Facts), "{transport}");
    }
}

#[test]
fn the_facts_of_the_largest_certificate_tls_carries_fit() {
    let names = vec!["a".repeat(253); 65_536 / 255];
    let whole = came_from(Some(certificate(names))).around(MESSAGE).expect("an envelope");
    assert!(opened(&whole, MESSAGE.len()).is_ok());
    let names = vec!["a".repeat(253); 400];
    assert_eq!(came_from(Some(certificate(names))).around(MESSAGE), Err(BadEnvelope::TooLong));
}
