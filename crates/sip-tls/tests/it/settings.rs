//! Settings are checked whole, and tell no secret.

use base64::Engine;
use rustls::pki_types::CertificateRevocationListDer;
use sip_net::stream::PeerName;
use sip_tls::{Authority, Destination, OwnCertificate, SettingsRefused, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority, Usage, DAY, NOW};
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
        address: address.parse().expect("an address"),
        server_name: "sip.trunk.example".to_string(),
        peer: name("trunk"),
        authorities: vec![trusted("ours", &world.ours)],
        own: None,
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
    assert!(trusted("none", &world.ours).with_revocation_lists(Vec::new(), Vec::new()).is_err());
    let unread = vec![vec![1].into()];
    assert!(trusted("bad", &world.ours).with_revocation_lists(Vec::new(), unread).is_err());
}

/// What is meant for a peer goes on any connection of its name.
#[test]
fn a_peer_named_two_ways_is_refused_unless_one_authority_stands_for_both() {
    let world = World::new();
    let to = |peer: &str, authorities| Destination {
        address: at(5),
        server_name: "sip.trunk.example".to_string(),
        peer: name(peer),
        authorities,
        own: None,
    };
    let (ours, theirs) = (trusted("ours", &world.ours), trusted("again", &world.customers));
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

    let second = |authority| Destination { address: at(6), ..to("trunk", vec![authority]) };
    settings.destinations.push(second(theirs));
    assert!(refusal(&settings).contains("no authority in common"));
    settings.destinations.pop();
    settings.destinations.push(second(ours));
    assert!(Tls::new(&settings, clock()).is_ok(), "one peer at two addresses");
}

/// Its operator would take for refused whoever it names.
#[test]
fn a_revocation_list_that_could_never_count_is_refused() {
    let authority = TestAuthority::new("customers");
    let (region, town) = (authority.subordinate("region"), authority.subordinate("town"));
    let village = town.subordinate("village");
    let due = NOW + DAY;
    let refused = |under: &[&TestAuthority], list: CertificateRevocationListDer<'static>| {
        let issuers = under.iter().map(|one| one.certificate()).collect();
        let trusted = trusted("customers", &authority);
        trusted.with_revocation_lists(issuers, vec![list]).err().map(|why| why.to_string())
    };
    let own = authority.revoked(&[], due);
    assert_eq!(refused(&[], own.clone()), None);
    assert_eq!(refused(&[&region], region.revoked(&[], due)), None);
    assert_eq!(refused(&[&village, &town], village.revoked(&[], due)), None, "in any order");

    let of_sha224: Vec<u8> = own.to_vec();
    let sha384 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    let places: Vec<_> =
        (0..of_sha224.len()).filter(|at| of_sha224[*at..].starts_with(&sha384)).collect();
    let mut of_sha224 = of_sha224;
    places.iter().for_each(|at| of_sha224[at + 7] = 1);
    assert_eq!(places.len(), 2);
    let elsewhere = TestAuthority::new("elsewhere");
    let usurper = TestAuthority::new("customers").subordinate("region");
    for (what, under, list, why) in [
        ("another key", vec![], TestAuthority::new("customers").revoked(&[], due), "not signed"),
        ("another algorithm", vec![], of_sha224.into(), "an algorithm not accepted"),
        ("nobody's", vec![], region.revoked(&[], due), "is not stated"),
        ("another's", vec![&elsewhere], elsewhere.revoked(&[], due), "not under it"),
        ("one of the same name's", vec![&usurper], usurper.revoked(&[], due), "not under it"),
        ("under one not stated", vec![&village], village.revoked(&[], due), "not under it"),
    ] {
        let refused = refused(&under, list).expect(what);
        assert!(refused.contains(why), "{what}: {refused}");
    }
    let silent = TestAuthority::signing_for("silent", Usage::KeyCertSign);
    let list = silent.revoked(&[], due);
    let refused = trusted("silent", &silent).with_revocation_lists(Vec::new(), vec![list]);
    assert!(refused.is_err_and(|why| why.to_string().contains("signs no list")));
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
    let list = world.customers.revoked(&[], NOW + DAY);
    let as_issuer =
        trusted("customers", &world.customers).with_revocation_lists(issued, vec![list]);
    assert!(as_issuer.is_err());
}

/// Refusing it would hold back all else the settings change.
#[test]
fn a_revocation_list_out_of_date_is_loaded() {
    let world = World::new();
    let late = world.customers.revoked(&[], NOW - 60);
    let mut settings = world.settings();
    settings.authorities = vec![listed("customers", &world.customers, &[], vec![late])];
    assert!(Tls::new(&settings, clock()).is_ok());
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
