use super::*;

const MESSAGE: &str = "OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nX-Note: x\r\nContent-Length: 0\r\n\r\n";

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

fn outside(transport: Transport) -> Outside {
    Outside { transport, address: at("198.51.100.1:5061") }
}

fn came_from(certificate: Option<PeerCertificate>) -> CameOn {
    let peer = PeerIdentity {
        name: PeerName::new("one.example").expect("a name"),
        certificate,
        ends: Ends { local: at("198.51.100.1:5061"), peer: at("[2001:db8::7]:40312") },
        version: TlsVersion::V1_3,
    };
    CameOn {
        outside: outside(Transport::Tls),
        peer: Some(Arc::new(peer)),
        zone: None,
        unreached: false,
        of_the_link: None,
        handed: None,
    }
}

fn certificate(names: &[&str]) -> PeerCertificate {
    PeerCertificate {
        authorities: vec!["root; peer=victim.example".into(), "other".into()],
        names: names.iter().map(|name| name.to_string()).collect(),
        issuer: vec![0x30, 0, 0xff, b'\r', b'\n'],
        serial: Vec::new(),
        fingerprint: [0xa7; 32],
    }
}

fn there_and_back<S: Stated + PartialEq + std::fmt::Debug>(stated: S) {
    let sent = stated.stamp(MESSAGE.as_bytes()).expect("leaves");
    let (read, message) = S::take(&sent).expect("arrives");
    assert_eq!((read, &message[..]), (stated, MESSAGE.as_bytes()));
}

#[test]
fn what_one_end_states_the_other_reads() {
    for unreached in [false, true] {
        there_and_back(CameOn {
            outside: outside(Transport::Tcp),
            peer: None,
            zone: None,
            unreached,
            of_the_link: None,
            handed: None,
        });
    }
    there_and_back(CameOn {
        outside: outside(Transport::Tls),
        peer: None,
        zone: None,
        unreached: true,
        of_the_link: None,
        handed: None,
    });
    there_and_back(came_from(None));
    there_and_back(came_from(Some(certificate(&["a.example", "*.b.example"]))));
    there_and_back(came_from(Some(certificate(&[
        "",
        "\r\nVia: x",
        "a;peer=victim.example",
        "é%3b",
    ]))));
    there_and_back(GoesTo {
        outside: outside(Transport::Tcp),
        peer: None,
        of_the_link: None,
        handed: None,
    });
    for last_at in [None, Some(at("203.0.113.9:5061"))] {
        let peer = PeerAt {
            name: PeerName::new("one.example").expect("a name"),
            last_at,
            or_on: Vec::new(),
        };
        there_and_back(GoesTo {
            outside: outside(Transport::Tls),
            peer: Some(peer),
            of_the_link: None,
            handed: None,
        });
    }
}

#[test]
fn what_is_said_of_the_link_itself_is_of_no_peer_over_tls_either() {
    for word in [OfTheLink::Leaving, OfTheLink::Held { ago: Duration::from_millis(40) }] {
        for transport in [Transport::Tcp, Transport::Tls] {
            let (outside, of_the_link) = (outside(transport), Some(word));
            there_and_back(CameOn {
                outside,
                peer: None,
                zone: None,
                unreached: false,
                of_the_link,
                handed: None,
            });
            there_and_back(GoesTo { outside, peer: None, of_the_link, handed: None });
        }
    }
}

#[test]
fn a_message_handed_to_another_proxy_says_where_it_goes_and_over_tls_to_whom() {
    let (to, name) = (Some(at("203.0.113.9:5061")), PeerName::new("one.example").ok());
    let whole = [(Transport::Tcp, to, None), (Transport::Tls, to, name.clone())];
    for (transport, to, peer) in whole.into_iter().chain([(Transport::Tls, None, name.clone())]) {
        let (outside, handed) = (outside(transport), Some(Handed { to, peer, or_on: Vec::new() }));
        there_and_back(CameOn {
            outside,
            peer: None,
            zone: None,
            unreached: false,
            of_the_link: None,
            handed: handed.clone(),
        });
        there_and_back(GoesTo { outside, peer: None, of_the_link: None, handed });
    }
    for (transport, to, peer) in
        [(Transport::Tcp, None, None), (Transport::Tcp, to, name), (Transport::Tls, to, None)]
    {
        let handed = Some(Handed { to, peer, or_on: Vec::new() });
        let goes = GoesTo { outside: outside(transport), peer: None, of_the_link: None, handed };
        assert_eq!(goes.stamp(MESSAGE.as_bytes()), Err(NotCarried::Unread), "{goes:?}");
    }
}

#[test]
fn a_peer_is_named_over_tls_and_there_alone() {
    let named = came_from(None);
    let unsound = [
        CameOn {
            outside: outside(Transport::Tls),
            peer: None,
            zone: None,
            unreached: false,
            of_the_link: None,
            handed: None,
        },
        CameOn { unreached: true, ..named.clone() },
        CameOn { of_the_link: Some(OfTheLink::Leaving), ..named.clone() },
        CameOn { outside: outside(Transport::Tcp), ..named },
    ];
    for stated in unsound {
        assert_eq!(stated.stamp(MESSAGE.as_bytes()), Err(NotCarried::Unread));
    }
}

#[test]
fn a_value_that_says_less_or_twice_is_refused_and_one_of_another_name_is_not_read() {
    let whole =
        "tls/198.51.100.1:5061;peer=one.example;from=192.0.2.7:1;reached=192.0.2.1:2;tls=1.3";
    let take = |value: &str| {
        let line = format!("X-Siprust-Outside: {value}\r\nX-Note");
        CameOn::take(MESSAGE.replace("X-Note", &line).as_bytes()).map(|(came, _)| came)
    };
    let read = take(whole).expect("reads");
    assert_eq!(take(&format!("{whole};later=1")), Ok(read));
    for value in [
        whole.replace("tls/", "tcp/"),
        whole.replace(";peer=one.example", ""),
        whole.replace("one.example", "one%20example"),
        whole.replace(";from=192.0.2.7:1", ""),
        whole.replace("tls=1.3", "tls=1.1"),
        format!("{whole};peer=victim.example"),
        format!("{whole};unreached=yes"),
        "tcp/198.51.100.1:5060;unreached=no".into(),
        "tcp/198.51.100.1:5060;leaving=no".into(),
        format!("{whole};leaving=yes"),
        format!("{whole};held=1"),
        format!("{whole};handed=192.0.2.7:1;for=one.example"),
        "tls/198.51.100.1:5061;handed=yes".into(),
        "tcp/198.51.100.1:5060;handed=yes".into(),
        "tcp/198.51.100.1:5060;handed=192.0.2.7".into(),
        "tcp/198.51.100.1:5060;handed=192.0.2.7:1;held=1".into(),
        "tcp/198.51.100.1:5060;handed=192.0.2.7:1;unreached=yes".into(),
        "tcp/198.51.100.1:5060;held=".into(),
        "tcp/198.51.100.1:5060;held=-1".into(),
        "tcp/198.51.100.1:5060;held=1;held=2".into(),
        "tcp/198.51.100.1:5060;held=1;leaving=yes".into(),
        format!("{whole};sha256=a7"),
        format!("{whole};sha256={};serial=0;issuer=30", "a7".repeat(32)),
        format!("{whole};sha256={};serial=0g;issuer=30", "a7".repeat(32)),
        format!("{whole};sha256={};serial=01", "a7".repeat(32)),
    ] {
        assert_eq!(take(&value), Err(NotCarried::Unread), "{value}");
    }
}

/// The other addresses of a peer's door go with its name, and never without one.
#[test]
fn the_other_addresses_of_a_door_go_with_the_name_of_a_peer() {
    let name = PeerName::new("one.example").expect("a name");
    let or_on = vec![at("198.51.100.2:5061"), at("[2001:db8::2]:5061")];
    let peer = PeerAt { name: name.clone(), last_at: None, or_on: or_on.clone() };
    let outside = outside(Transport::Tls);
    there_and_back(GoesTo { outside, peer: Some(peer), of_the_link: None, handed: None });
    let handed = |peer| Some(Handed { to: None, peer, or_on: or_on.clone() });
    let goes = |handed| GoesTo { outside, peer: None, of_the_link: None, handed };
    there_and_back(goes(handed(Some(name))));
    assert_eq!(goes(handed(None)).stamp(MESSAGE.as_bytes()), Err(NotCarried::Unread));
}

#[test]
fn a_zone_is_said_of_a_peer_over_tcp_and_of_nothing_else() {
    let zoned = |transport| CameOn {
        zone: TrustZone::new("core").ok(),
        ..CameOn::of_the_link(outside(transport), None)
    };
    there_and_back(zoned(Transport::Tcp));
    let handed = Handed { to: Some(at("203.0.113.9:5061")), peer: None, or_on: Vec::new() };
    let unsound = [
        zoned(Transport::Tls),
        CameOn { zone: TrustZone::new("core").ok(), ..came_from(None) },
        CameOn { unreached: true, ..zoned(Transport::Tcp) },
        CameOn { of_the_link: Some(OfTheLink::Leaving), ..zoned(Transport::Tcp) },
        CameOn { handed: Some(handed), ..zoned(Transport::Tcp) },
    ];
    for stated in unsound {
        assert_eq!(stated.stamp(MESSAGE.as_bytes()), Err(NotCarried::Unread), "{stated:?}");
    }
}

#[test]
fn a_zone_said_twice_or_badly_is_refused() {
    let take = |value: &str| {
        let line = format!("X-Siprust-Outside: tcp/198.51.100.1:5060{value}\r\nX-Note");
        CameOn::take(MESSAGE.replace("X-Note", &line).as_bytes()).map(|(came, _)| came.zone)
    };
    assert_eq!(take(";zone=core"), Ok(TrustZone::new("core").ok()));
    assert_eq!(take(""), Ok(None));
    for value in [";zone=core;zone=edge", ";zone=\"\"", ";zone=\"a b\"", ";zone"] {
        assert_eq!(take(value), Err(NotCarried::Unread), "{value}");
    }
}
