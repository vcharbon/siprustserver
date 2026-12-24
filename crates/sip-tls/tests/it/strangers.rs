//! Who a listener lets in: each way of not being the peer one claims to be, with
//! the reason counted for it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use rustls::{HandshakeKind, SignatureScheme};
use sip_net::stream::{Ends, Insecure, PeerCertificate, PeerName, Securing, TlsVersion};
use sip_tls::{Authority, KeyUse, PeerPolicy, Tls, TlsSettings};
use sip_tls_testkit::{Holder, Purpose, TestAuthority, DAY, NOW};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

use crate::setup::*;

fn serving(world: &World, change: impl FnOnce(&mut TlsSettings)) -> Tls {
    let mut settings = world.settings();
    change(&mut settings);
    Tls::new(&settings, clock()).expect("serves")
}

#[tokio::test]
async fn a_peer_is_known_by_the_certificate_it_proved() {
    let world = World::new();
    let shows = world.customers.issue(&Holder::of(&["A.Boxes.example"]));
    for (versions, version) in [(V13, TlsVersion::V1_3), (V12, TlsVersion::V1_2)] {
        let config = client_with(Some(shown(&shows, &shows)), versions);
        let (secured, client) = met(&world.tls(), at(7), HERE, config).await;
        let (mut secured, mut client) = (secured.expect("secured"), client.expect("connected"));
        let peer = &secured.peer;
        assert_eq!((peer.name.as_str(), peer.version), ("a.boxes.example", version));
        assert_eq!(peer.ends, Ends { local: at(1), peer: at(7) });
        let certificate = peer.certificate.as_ref().expect("a certificate");
        assert_eq!(certificate.names, ["a.boxes.example"]);
        assert_eq!(certificate.authorities, [Arc::from("customers")]);
        assert!(!certificate.serial.is_empty() && !certificate.issuer.is_empty());

        client.write_all(b"ping").await.expect("writes");
        let mut read = [0; 4];
        secured.stream.read_exact(&mut read).await.expect("reads");
        assert_eq!(&read, b"ping");
    }
}

#[tokio::test]
async fn a_peer_that_shows_no_certificate_is_refused_except_from_a_listed_address() {
    let world = World::new();
    let listed = [(at(9).ip(), name("old-gateway"))];
    let tls = serving(&world, |s| s.without_certificate = listed.to_vec());
    for versions in [V13, V12] {
        let refused = met(&tls, at(7), HERE, client_with(None, versions)).await.0;
        assert_eq!(refused.err(), Some(Insecure::NoCertificate));
        let secured = met(&tls, at(9), HERE, client_with(None, versions)).await.0;
        let peer = secured.expect("secured").peer;
        assert_eq!((peer.name.as_str(), peer.certificate), ("old-gateway", None));
    }
    let mapped: SocketAddr = "[::ffff:192.0.2.9]:5061".parse().expect("an address");
    assert!(met(&tls, mapped, HERE, client_with(None, V13)).await.0.is_ok());
}

/// A listed address excuses the absence of a certificate, not a bad one.
#[tokio::test]
async fn a_certificate_shown_from_a_listed_address_is_judged_as_any() {
    let world = World::new();
    let listed = [(at(9).ip(), name("old-gateway"))];
    let tls = serving(&world, |s| s.without_certificate = listed.to_vec());
    let forged = TestAuthority::new("customers").issue(&Holder::of(&["a.boxes.example"]));
    let refused = met(&tls, at(9), HERE, client(&forged)).await.0;
    assert_eq!(refused.err(), Some(Insecure::Untrusted));
    let known = met(&tls, at(9), HERE, client(&world.a_box())).await.0;
    assert_eq!(known.expect("secured").peer.name.as_str(), "a.boxes.example");
}

/// A certificate is public: showing one proves nothing without its key.
#[tokio::test]
async fn the_certificate_of_another_is_worth_nothing_without_its_key() {
    let world = World::new();
    let (stolen, thief) = (world.a_box(), world.a_box());
    for versions in [V13, V12] {
        let config = client_with(Some(shown(&stolen, &thief)), versions);
        let refused = met(&world.tls(), at(7), HERE, config).await.0;
        assert_eq!(refused.err(), Some(Insecure::KeyNotProven));
    }
}

#[tokio::test]
async fn a_certificate_no_trusted_authority_issued_is_refused() {
    let world = World::new();
    let holder = Holder::of(&["a.boxes.example"]);
    let namesake = TestAuthority::new("customers").issue(&holder);
    assert_eq!(verdict(&world.tls(), &namesake).await, Err(Insecure::Untrusted));
    let from_ours = world.ours.issue(&holder);
    assert_eq!(verdict(&world.tls(), &from_ours).await, Err(Insecure::Untrusted));

    let boxed = world.a_box();
    let issuing = TestAuthority::acting_as_issuer(&boxed, &Holder::of(&["a.boxes.example"]));
    let by_a_box = issuing.issue(&Holder::of(&["b.boxes.example"]));
    assert_eq!(verdict(&world.tls(), &by_a_box).await, Err(Insecure::Untrusted));
}

#[tokio::test]
async fn a_certificate_outside_its_dates_is_refused() {
    let world = World::new();
    for dates in [(NOW - 9 * DAY, NOW - 60), (NOW + 60, NOW + 9 * DAY)] {
        let issued = world.customers.issue(&Holder { dates, ..Holder::of(&["a.boxes.example"]) });
        assert_eq!(verdict(&world.tls(), &issued).await, Err(Insecure::Dates));
    }
}

#[tokio::test]
async fn a_sound_certificate_that_names_no_peer_or_two_is_refused() {
    let world = World::new();
    let named = |names: &[&str]| world.customers.issue(&Holder::of(names));
    let in_common_name = Holder { common_name: "a.boxes.example".to_string(), ..Holder::of(&[]) };
    let many: Vec<String> = (0..101).map(|n| format!("n{n}.other.example")).collect();
    let many: Vec<&str> =
        std::iter::once("a.boxes.example").chain(many.iter().map(String::as_str)).collect();
    for issued in [
        named(&[]),
        named(&["boxes.example"]),
        named(&["a.boxes.example.evil.example"]),
        named(&["*.boxes.example"]),
        named(&["a.boxes.example", "b.boxes.example"]),
        named(&many),
        world.customers.issue(&in_common_name),
    ] {
        assert_eq!(verdict(&world.tls(), &issued).await, Err(Insecure::Unnamed));
    }
    let uri = Holder { uris: vec!["sip:c.boxes.example".to_string()], ..Holder::of(&[]) };
    let named_by_uri = world.customers.issue(&uri);
    assert_eq!(verdict(&world.tls(), &named_by_uri).await, Err(Insecure::Unnamed));
    let reading_uris = serving(&world, |s| s.sip_uri_names = true);
    assert_eq!(verdict(&reading_uris, &named_by_uri).await.as_deref(), Ok("c.boxes.example"));
}

/// An authority limited to one domain signs any URI: a name constraint on DNS
/// names says nothing of them (RFC 5280 §4.2.1.10).
#[tokio::test]
async fn an_authority_limited_to_a_domain_names_no_peer_out_of_it() {
    let world = World::new();
    let limited = world.customers.subordinate_for("limited", "a.boxes.example");
    let by_name = |name: &str| limited.issue(&Holder::of(&[name]));
    let uris = vec!["sip:b.boxes.example".to_string()];
    let by_uri = limited.issue(&Holder { uris, ..Holder::of(&[]) });
    let tls = world.tls();
    assert_eq!(verdict(&tls, &by_name("a.boxes.example")).await.as_deref(), Ok("a.boxes.example"));
    assert!(verdict(&tls, &by_name("b.boxes.example")).await.is_err());
    assert_eq!(verdict(&tls, &by_uri).await, Err(Insecure::Unnamed));
}

/// An authority may sign any name, so each names its own customers alone.
#[tokio::test]
async fn an_authority_vouches_for_no_peer_of_another() {
    let world = World::new();
    let carriers = TestAuthority::new("carriers");
    let tls = serving(&world, |s| {
        s.authorities.push(trusted("carriers", &carriers));
        s.policy = peers(&[("*.boxes.example", "customers"), ("sip.trunk.example", "carriers")]);
    });
    let trunk = Holder::of(&["sip.trunk.example"]);
    let issued = carriers.issue(&trunk);
    assert_eq!(verdict(&tls, &issued).await.as_deref(), Ok("sip.trunk.example"));
    let usurped = world.customers.issue(&trunk);
    assert_eq!(verdict(&tls, &usurped).await, Err(Insecure::Unnamed));
}

#[tokio::test]
async fn a_chain_is_followed_to_its_root_and_only_so_far() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let issued = region.issue(&Holder::of(&["a.boxes.example"]));
    assert_eq!(verdict(&world.tls(), &issued).await.as_deref(), Ok("a.boxes.example"));
    let mut alone = issued;
    alone.chain.truncate(1);
    assert_eq!(verdict(&world.tls(), &alone).await, Err(Insecure::Untrusted));

    let mut padded = world.a_box();
    let padding = (0..5).map(|n| world.customers.subordinate(&format!("s{n}")).certificate());
    padded.chain.extend(padding);
    assert_eq!(verdict(&world.tls(), &padded).await, Err(Insecure::Untrusted));
    padded.chain.pop();
    assert_eq!(verdict(&world.tls(), &padded).await.as_deref(), Ok("a.boxes.example"));

    let long: Vec<String> = (0..1_200).map(|n| format!("n{n}.of.a.long.list.example")).collect();
    let long: Vec<&str> = long.iter().map(String::as_str).collect();
    padded.chain.truncate(1);
    padded.chain.push(world.customers.issue(&Holder::of(&long)).chain.remove(0));
    assert!(padded.chain.iter().map(|der| der.len()).sum::<usize>() > 32_768);
    assert_eq!(verdict(&world.tls(), &padded).await, Err(Insecure::Untrusted));
}

/// Certificates of one name may each have issued the others, so a search for a
/// path tries every order of them, before any signature.
#[tokio::test]
async fn a_chain_made_to_be_searched_for_long_is_refused_at_once() {
    let world = World::new();
    let maze: Vec<_> = (0..8).map(|_| TestAuthority::new("customers")).collect();
    let lost = maze.first().expect("one").issue(&Holder::of(&["a.boxes.example"]));
    for mut shows in [lost, world.a_box()] {
        shows.chain.extend(maze.iter().map(TestAuthority::certificate));
        let started = std::time::Instant::now();
        assert_eq!(verdict(&world.tls(), &shows).await, Err(Insecure::Untrusted));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}

fn listing(
    world: &World,
    lists: Vec<rustls::pki_types::CertificateRevocationListDer<'static>>,
) -> Authority {
    trusted("customers", &world.customers).with_revocation_lists(lists).expect("reads")
}

#[tokio::test]
async fn a_revoked_certificate_is_refused_and_so_is_one_no_list_tells_of() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let holder = Holder::of(&["a.boxes.example"]);
    let (good, bad) = (region.issue(&holder), region.issue(&holder));
    let (due, late) = (NOW + DAY, NOW - 60);
    let root = |due: i64| world.customers.revoked(&[], due);
    let of_region = |due: i64| region.revoked(&[bad.serial()], due);

    let both = serving(&world, |s| {
        s.authorities = vec![listing(&world, vec![root(due), of_region(due)])];
    });
    assert_eq!(verdict(&both, &good).await.as_deref(), Ok("a.boxes.example"));
    assert_eq!(verdict(&both, &bad).await, Err(Insecure::Revoked));

    let root_only = serving(&world, |s| s.authorities = vec![listing(&world, vec![root(due)])]);
    assert_eq!(verdict(&root_only, &good).await, Err(Insecure::RevocationUnknown));
    let root_only_leniently = serving(&world, |s| {
        s.authorities = vec![listing(&world, vec![root(late)])];
        s.stale_revocation_lists = true;
    });
    let refused = verdict(&root_only_leniently, &good).await;
    assert_eq!(refused, Err(Insecure::RevocationUnknown), "late lists are taken, none is not");

    let stale = [root(due), of_region(late)];
    let strict = serving(&world, |s| s.authorities = vec![listing(&world, stale.to_vec())]);
    assert_eq!(verdict(&strict, &good).await, Err(Insecure::RevocationUnknown));
    let lenient = serving(&world, |s| {
        s.authorities = vec![listing(&world, stale.to_vec())];
        s.stale_revocation_lists = true;
    });
    assert_eq!(verdict(&lenient, &good).await.as_deref(), Ok("a.boxes.example"));
    assert_eq!(verdict(&lenient, &bad).await, Err(Insecure::Revoked));

    let no_region = world.customers.revoked(&[region.serial()], due);
    let lists = vec![no_region, of_region(due)];
    let cut_off = serving(&world, |s| s.authorities = vec![listing(&world, lists)]);
    assert_eq!(verdict(&cut_off, &good).await, Err(Insecure::Revoked), "its issuer is revoked");
}

/// The list of the authority above is late: that of the certificate's own issuer
/// still tells it is revoked, and no other authority lets it in.
#[tokio::test]
async fn a_revocation_is_told_whatever_list_is_missing_and_whoever_else_vouches() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let of_region = || region.revoked(&[shows.serial()], NOW + DAY);
    for above in [vec![], vec![world.customers.revoked(&[], NOW - 60)]] {
        let lists = [above, vec![of_region()]].concat();
        let tls = serving(&world, |s| {
            s.authorities = vec![listing(&world, lists), trusted("region", &region)];
            s.policy = peers(&[("a.boxes.example", "region")]);
        });
        assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Revoked));
    }
}

/// What is signed by an authority under the trusted one cannot be checked as it
/// is loaded: it tells nothing, and is not taken for a revocation.
#[tokio::test]
async fn a_list_its_issuer_did_not_sign_leaves_the_revocation_unknown() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let forged = TestAuthority::new("region").revoked(&[shows.serial()], NOW + DAY);
    let lists = vec![world.customers.revoked(&[], NOW + DAY), forged];
    let tls = serving(&world, |s| s.authorities = vec![listing(&world, lists)]);
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::RevocationUnknown));
}

#[tokio::test]
async fn the_stated_key_usage_counts_where_the_listener_says_so() {
    let world = World::new();
    let for_use = |purposes: &[Purpose]| {
        let holder = Holder { purposes: purposes.to_vec(), ..Holder::of(&["a.boxes.example"]) };
        world.customers.issue(&holder)
    };
    let strict = serving(&world, |s| s.key_use = KeyUse::Authentication);
    let any = world.tls();
    for allowed in [&[][..], &[Purpose::ClientAuth], &[Purpose::ServerAuth]] {
        assert!(verdict(&strict, &for_use(allowed)).await.is_ok(), "{allowed:?}");
    }
    let signing = for_use(&[Purpose::CodeSigning, Purpose::EmailProtection]);
    assert_eq!(verdict(&strict, &signing).await, Err(Insecure::Untrusted));
    assert!(verdict(&any, &signing).await.is_ok());
}

#[tokio::test]
async fn a_peer_that_asks_for_another_server_is_dropped() {
    let world = World::new();
    let (tls, shows) = (world.tls(), world.a_box());
    let strict = serving(&world, |s| s.server_name_required = true);
    for (server, by_default, when_required) in [
        (HERE, None, None),
        ("SIP.here.example", None, None),
        ("other.example", Some(Insecure::ServerName), Some(Insecure::ServerName)),
        ("192.0.2.1", None, Some(Insecure::ServerName)),
    ] {
        let refused = met(&tls, at(7), server, client(&shows)).await.0.err();
        assert_eq!(refused, by_default, "{server}");
        let refused = met(&strict, at(7), server, client(&shows)).await.0.err();
        assert_eq!(refused, when_required, "{server}");
    }
}

/// A resumed connection would not show its certificate again.
#[tokio::test]
async fn each_connection_shows_its_certificate_anew() {
    let world = World::new();
    let (tls, shows) = (world.tls(), world.a_box());
    for versions in [V13, V12] {
        let config = Arc::new(client_with(Some(shown(&shows, &shows)), versions));
        for _ in 0..3 {
            let (secured, client) = met_with(&tls, at(7), HERE, config.clone()).await;
            let (mut secured, mut client) = (secured.expect("secured"), client.expect("connects"));
            secured.stream.write_all(b"x").await.expect("writes");
            secured.stream.flush().await.expect("flushes");
            client.read_u8().await.expect("reads");
            let session = client.get_ref().1;
            assert_eq!(session.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(session.tls13_tickets_received(), 0);
        }
    }
}

#[derive(Debug)]
struct Hinted {
    shows: Arc<dyn ResolvesClientCert>,
    hints: Arc<Mutex<Option<usize>>>,
}

impl ResolvesClientCert for Hinted {
    fn resolve(&self, hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        *self.hints.lock().unwrap() = Some(hints.len());
        self.shows.resolve(hints, schemes)
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn a_stranger_is_not_told_which_authorities_are_trusted() {
    let (world, hints) = (World::new(), Arc::new(Mutex::new(None)));
    let shows = world.a_box();
    let hinted = Hinted { shows: shown(&shows, &shows), hints: hints.clone() };
    let config = client_with(Some(Arc::new(hinted)), V13);
    assert!(met(&world.tls(), at(7), HERE, config).await.0.is_ok());
    assert_eq!(*hints.lock().unwrap(), Some(0));
}

async fn heard(tls: &Tls, bytes: &[u8]) -> Option<Insecure> {
    let (near, mut far) = duplex(64 * 1024);
    far.write_all(bytes).await.expect("writes");
    far.shutdown().await.expect("closes");
    tls.accept(Box::new(near), Ends { local: at(1), peer: at(7) }).await.err()
}

#[tokio::test]
async fn what_is_no_tls_is_refused() {
    let tls = World::new().tls();
    assert_eq!(heard(&tls, b"OPTIONS sip:a SIP/2.0\r\n\r\n").await, Some(Insecure::Protocol));
    assert_eq!(heard(&tls, &[0xff; 4096]).await, Some(Insecure::Protocol));
    assert_eq!(heard(&tls, &[0x16, 3, 1, 0xff, 0xff]).await, Some(Insecure::Protocol));
    assert_eq!(heard(&tls, &[]).await, Some(Insecure::Broken));
    assert_eq!(heard(&tls, &[0x16, 3, 1, 0, 5, 1]).await, Some(Insecure::Broken));
}

struct Faulty;

impl PeerPolicy for Faulty {
    fn name(&self, _: &PeerCertificate, _: SocketAddr) -> Option<PeerName> {
        panic!("a fault of the policy")
    }

    fn authorities_of(&self, _: &PeerName, _: &[Arc<str>]) -> Vec<Arc<str>> {
        Vec::new()
    }
}

#[tokio::test]
async fn a_policy_that_panics_lets_nobody_in() {
    let world = World::new();
    let tls = serving(&world, |s| s.policy = Arc::new(Faulty));
    assert_eq!(verdict(&tls, &world.a_box()).await, Err(Insecure::Fault));
}

/// A stranger is refused within the handshake, before it is told that it is
/// over, not only once it is.
#[tokio::test]
async fn a_strangers_handshake_never_completes() {
    let world = World::new();
    let forged = TestAuthority::new("customers").issue(&Holder::of(&["a.boxes.example"]));
    for resolver in [None, Some(shown(&forged, &forged))] {
        let (refused, client) = met(&world.tls(), at(7), HERE, client_with(resolver, V12)).await;
        assert!(refused.is_err() && client.is_err());
    }
}
