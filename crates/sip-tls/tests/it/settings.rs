//! Settings are checked whole, and tell no secret.

use base64::Engine;
use sip_net::stream::PeerName;
use sip_tls::{
    Authority, Destination, ListedAuthority, OwnCertificate, Place, SettingsRefused, Tls,
    TlsSettings,
};
use sip_tls_testkit::der::{element, parts};
use sip_tls_testkit::{Holder, TestAuthority, Usage, DAY, NOW};
use std::sync::Arc;
use std::time::Duration;

use crate::setup::*;

fn refusal(settings: &TlsSettings) -> String {
    Tls::new(settings, clock()).err().expect("refused").to_string()
}

#[test]
fn settings_that_cannot_serve_are_refused_with_what_is_wrong() {
    let world = World::new();
    let issued = |holder: Holder| own(&world.ours.issue(&holder));
    let here = Holder::of(&[HERE]);
    let (one, other) = (world.ours.issue(&here), world.ours.issue(&here));
    let mixed = OwnCertificate::new(one.chain.clone(), other.key.clone_key());
    let past = Holder { dates: (NOW - 9 * DAY, NOW - 60), ..here.clone() };
    let future = Holder { dates: (NOW + 60, NOW + 9 * DAY), ..here.clone() };
    let copy = Authority::new("copy", vec![world.customers.certificate()]).expect("reads");
    let namesake = trusted("customers", &TestAuthority::new("another"));
    let to = |address: &str| Destination {
        place: Place::Address(address.parse().expect("an address")),
        server_name: "sip.trunk.example".to_string(),
        peer: name("trunk"),
        authorities: vec![trusted("ours", &world.ours)],
        own: None,
        stay_connected: false,
    };
    let unnamed = Destination { server_name: "192.0.2.5".to_string(), ..to("192.0.2.5:5061") };
    let twice = vec![to("192.0.2.5:5061"), to("[::ffff:192.0.2.5]:5061")];
    let listed: Vec<(_, PeerName)> = vec![(at(9).ip(), name("a")), (at(9).ip(), name("b"))];
    type Change<'a> = Box<dyn FnOnce(&mut TlsSettings) + 'a>;
    let cases: Vec<(&str, Change<'_>)> = vec![
        ("private key is not", Box::new(|s| s.own = mixed)),
        ("outside its dates", Box::new(|s| s.own = issued(past))),
        ("outside its dates", Box::new(|s| s.own = issued(future))),
        ("not for sip.here.example", Box::new(|s| s.own = issued(Holder::of(&["x.example"])))),
        ("no certificate", Box::new(|s| s.own = OwnCertificate::new(vec![], one.key.clone_key()))),
        ("no server name", Box::new(|s| s.server_names.push("*.here.example".to_string()))),
        ("two authorities", Box::new(|s| s.authorities.push(copy))),
        ("two authorities", Box::new(|s| s.authorities.push(namesake))),
        ("nobody could connect", Box::new(|s| s.authorities.clear())),
        ("not trusted here", Box::new(|s| s.policy = peers(&[("*.boxes.example", "x")]))),
        ("stated twice", Box::new(|s| s.without_certificate = listed)),
        ("stated twice", Box::new(|s| s.destinations = twice)),
        ("no server name", Box::new(|s| s.destinations = vec![unnamed])),
        ("1 s at least", Box::new(|s| s.judged_every = Duration::from_millis(999))),
        ("no time", Box::new(|s| s.hello_within = Duration::ZERO)),
        ("it is empty", Box::new(|s| s.policy = peers(&[]))),
        (
            "none is stated",
            Box::new(|s| {
                s.server_names.clear();
                s.server_name_required = true;
            }),
        ),
    ];
    for (why, change) in cases {
        let mut settings = world.settings();
        change(&mut settings);
        let refused = refusal(&settings);
        assert!(refused.contains(why), "{why:?}: {refused}");
    }
    assert!(Authority::new("", vec![world.ours.certificate()]).is_err());
    assert!(Authority::new("empty", Vec::new()).is_err());
    assert!(Authority::new("bad", vec![vec![1, 2, 3].into()]).is_err());
}

/// What is meant for a peer goes on any connection of its name.
#[test]
fn a_peer_named_two_ways_is_refused_unless_one_authority_stands_for_both() {
    let world = World::new();
    let to = |peer: &str, authorities| Destination {
        place: at(5).into(),
        server_name: "sip.trunk.example".to_string(),
        peer: name(peer),
        authorities,
        own: None,
        stay_connected: false,
    };
    let (ours, theirs) = (trusted("ours", &world.ours), trusted("customers", &world.customers));
    for peer in ["a.boxes.example", "elsewhere.example"] {
        let usurps = peer == "a.boxes.example";
        let mut settings = world.settings();
        settings.without_certificate = vec![(at(9).ip(), name(peer))];
        assert_eq!(Tls::new(&settings, clock()).is_err(), usurps, "{peer}, by its address");
        let mut settings = world.settings();
        settings.destinations = vec![to(peer, vec![ours.clone()])];
        assert_eq!(Tls::new(&settings, clock()).is_err(), usurps, "{peer}, dialled");
        settings.destinations = vec![to(peer, vec![ours.clone(), theirs.clone()])];
        assert!(Tls::new(&settings, clock()).is_ok(), "{peer}, one authority for both ways");
    }

    let mut settings = world.settings();
    settings.destinations = vec![to("trunk", vec![ours.clone()])];
    settings.without_certificate = vec![(at(9).ip(), name("trunk"))];
    assert!(refusal(&settings).contains("is also named"), "by its address, and dialled");
    settings.without_certificate = vec![(at(9).ip(), name("trunk-in"))];
    assert!(Tls::new(&settings, clock()).is_ok(), "two names");

    let second = |authority| Destination { place: at(6).into(), ..to("trunk", vec![authority]) };
    settings.destinations.push(second(theirs));
    assert!(refusal(&settings).contains("no authority in common"));
    settings.destinations.pop();
    settings.destinations.push(second(ours));
    assert!(Tls::new(&settings, clock()).is_ok(), "one peer at two addresses");
}

/// The holder of any other certificate could issue its neighbour's.
#[test]
fn what_is_no_authoritys_certificate_is_not_trusted_as_one() {
    let world = World::new();
    let issued = world.a_box().chain;
    let denying = Holder { denies_authority: true, ..Holder::of(&["a.boxes.example"]) };
    let signs_no_certificate = TestAuthority::signing_for("lists", Usage::CrlSign);
    for certificates in [
        issued.clone(),
        world.customers.issue(&denying).chain,
        vec![signs_no_certificate.certificate()],
    ] {
        let refused = Authority::new("customers", certificates).expect_err("refused");
        assert!(refused.to_string().contains("not an authority's"), "{refused}");
    }
}

/// Its peers would all be refused, for a reason that says nothing of it.
#[test]
fn an_authority_that_could_never_vouch_is_refused() {
    let authority = TestAuthority::new("customers");
    let key = |algorithm: &[&[u8]], key: &[u8]| {
        let bits = element(0x03, &[&[0], key].concat());
        element(0x30, &[element(0x30, &algorithm.concat()), bits].concat())
    };
    let rsa = |bytes: usize| {
        let modulus = element(0x02, &[vec![0], vec![0xc5; bytes]].concat());
        let numbers = element(0x30, &[modulus, element(0x02, &[1, 0, 1])].concat());
        let of_rsa = element(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]);
        key(&[&of_rsa, &[5, 0]], &numbers)
    };
    let elliptic = element(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]);
    let p521 = element(0x06, &[0x2b, 0x81, 4, 0, 0x23]);
    let p521 = key(&[&elliptic, &p521], &[vec![4], vec![7; 132]].concat());
    let loads = |change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let changed = authority.rewriting(&authority.certificate(), |fields| change(fields));
        Authority::new("customers", vec![changed.into()]).map(drop).map_err(|e| e.to_string())
    };
    assert_eq!(loads(&|_| {}), Ok(()));
    for (what, key, serves) in
        [("RSA 2048", rsa(256), true), ("RSA 1024", rsa(128), false), ("P-521", p521, false)]
    {
        assert_eq!(loads(&|fields| fields[6] = key.clone()).is_ok(), serves, "{what}");
    }
    let constraints = element(0x30, &[vec![0x06, 3, 0x55, 0x1d, 30], vec![4, 2, 5, 0]].concat());
    let unread = loads(&|fields| {
        let stated = parts(&parts(&fields[7])[0]);
        fields[7] = element(0xa3, &element(0x30, &[stated.concat(), constraints.clone()].concat()));
    });
    assert!(unread.is_err_and(|why| why.contains("does not read")));
    let twice = loads(&|fields| {
        let stated = parts(&parts(&fields[7])[0]).concat();
        fields[7] = element(0xa3, &element(0x30, &[stated.clone(), stated].concat()));
    });
    assert!(twice.is_err_and(|why| why.contains("does not read")));
    let followed = [&authority.certificate()[..], &[0]].concat();
    let refused = Authority::new("customers", vec![followed.into()]).expect_err("refused");
    assert!(refused.to_string().contains("more than a certificate"), "{refused}");
}

/// Its lists would never be taken, and whom it issued never be told of.
#[test]
fn an_authority_that_signs_lists_is_refused_where_it_does_not_read() {
    let customers = trusted("customers", &TestAuthority::new("customers"));
    let source = Arc::new(Lists::new());
    let refused = ListedAuthority::new(&customers, vec![vec![1, 2, 3].into()], source);
    assert!(matches!(refused.map(drop), Err(SettingsRefused::BadAuthority { .. })));
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<String> =
        text.as_bytes().chunks(64).map(|l| String::from_utf8_lossy(l).into()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

#[test]
fn a_certificate_and_its_one_key_are_read_from_pem() {
    let world = World::new();
    let issued = world.ours.issue(&Holder::of(&[HERE]));
    let (chain, key) =
        (pem("CERTIFICATE", &issued.chain[0]), pem("PRIVATE KEY", issued.key.secret_der()));
    let read = OwnCertificate::from_pem(chain.as_bytes(), key.as_bytes()).expect("reads");
    assert_eq!(read.ends_at(), Ok(Duration::from_secs((NOW + 30 * DAY).unsigned_abs())));
    let settings = TlsSettings { own: read, ..world.settings() };
    assert!(Tls::new(&settings, clock()).is_ok());
    let long = Holder { dates: (NOW - DAY, NOW + 300 * DAY), ..Holder::of(&[HERE]) };
    let below = world.ours.subordinate("below").issue(&long);
    let read = OwnCertificate::new(below.chain, below.key);
    let end = Duration::from_secs((NOW + 30 * DAY).unsigned_abs());
    assert_eq!(read.ends_at(), Ok(end), "its issuer ends first");

    let two = format!("{key}{key}");
    for bad in [two.as_str(), chain.as_str(), "", "-----BEGIN PRIVATE KEY-----\nxx"] {
        assert!(OwnCertificate::from_pem(chain.as_bytes(), bad.as_bytes()).is_err());
    }
}

#[test]
fn no_text_holds_a_private_key() {
    let world = World::new();
    let issued = world.ours.issue(&Holder::of(&[HERE]));
    let shown = format!("{:?}", own(&issued));
    assert_eq!(shown, "OwnCertificate { chain: 1, .. }");
    let secret = "c2VjcmV0LWJ5dGVz";
    let bad = format!("-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n");
    let garbled =
        OwnCertificate::from_pem(pem("CERTIFICATE", &issued.chain[0]).as_bytes(), bad.as_bytes());
    let settings = TlsSettings { own: garbled.expect("is PEM"), ..world.settings() };
    let refused = Tls::new(&settings, clock()).err().expect("refused");
    assert_eq!(
        refused,
        SettingsRefused::OwnCertificate {
            why: "the private key is of no kind known here".to_string()
        }
    );
}
