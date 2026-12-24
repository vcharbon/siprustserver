//! A peer connected to by its name: where the name leads, when it is asked for, and
//! what becomes of the connections as it leads elsewhere.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::UnixTime;
use sip_net::stream::{Insecure, PeerName, Securing};
use sip_tls::{
    Destination, NameLookup, Place, Revocation, RevocationCheck, SettingsRefused, Tls, TlsSettings,
    VerifiedPath,
};
use sip_tls_testkit::{Behaves, Holder, MemoryNames, TestAuthority};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use crate::dialling::{dialled, server, trunk, TRUNK};
use crate::setup::*;

/// A side that connects to the peer `trunk` by its name.
struct Dialler {
    world: World,
    carriers: TestAuthority,
    names: Arc<MemoryNames>,
}

fn named(port: Option<u16>) -> Place {
    Place::Name { host: TRUNK.to_string(), port }
}

/// Lets the lookups under way answer.
async fn settled() {
    sleep(Duration::from_millis(1)).await;
}

impl Dialler {
    fn new() -> Self {
        let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
        Self { world, carriers, names: Arc::default() }
    }

    fn to(&self, place: Place) -> Destination {
        Destination { place, ..trunk(&self.carriers) }
    }

    fn settings(&self, destinations: Vec<Destination>) -> TlsSettings {
        let names: Arc<dyn NameLookup> = self.names.clone();
        TlsSettings { destinations, names: Some(names), ..self.world.settings() }
    }

    async fn at(&self, places: Vec<Place>) -> Tls {
        let destinations = places.into_iter().map(|place| self.to(place)).collect();
        let tls = Tls::new(&self.settings(destinations), clock()).expect("serves");
        settled().await;
        tls
    }
}

fn places(tls: &Tls) -> Vec<String> {
    tls.places(&name("trunk")).iter().map(SocketAddr::to_string).collect()
}

#[tokio::test(start_paused = true)]
async fn a_name_leads_where_its_srv_records_say_the_first_by_priority() {
    let dialler = Dialler::new();
    dialler
        .names
        .serve(TRUNK, &[(20, 0, 5071, "b.example"), (10, 0, 5061, "a.example"), (5, 0, 5061, ".")]);
    dialler.names.point("a.example", &["192.0.2.5", "0.0.0.0", "192.0.2.6", "192.0.2.5"]);
    dialler.names.point("b.example", &["192.0.2.5", "2001:db8::5"]);
    let tls = dialler.at(vec![named(None)]).await;
    let led = ["192.0.2.5:5061", "192.0.2.6:5061", "192.0.2.5:5071", "[2001:db8::5]:5071"];
    assert_eq!(places(&tls), led);
    assert_eq!(tls.expected("192.0.2.5:5071".parse().unwrap()), [name("trunk")]);
    assert_eq!(tls.places(&name("another")), []);
    assert!(!dialler.names.asked().contains(&".".to_string()), "it says there is none");
}

#[tokio::test(start_paused = true)]
async fn without_srv_records_or_with_a_port_the_name_itself_is_asked_for() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let tls = dialler.at(vec![named(None)]).await;
    assert_eq!(places(&tls), ["192.0.2.5:5061"]);
    assert_eq!(dialler.names.asked(), [format!("_sips._tcp.{TRUNK}"), TRUNK.to_string()]);

    dialler.names.serve(TRUNK, &[(1, 1, 5099, "a.example")]);
    let tls = dialler.at(vec![named(Some(5_071))]).await;
    assert_eq!(places(&tls), ["192.0.2.5:5071"]);
    assert_eq!(dialler.names.asked(), [TRUNK]);
}

#[tokio::test(start_paused = true)]
async fn an_answer_of_many_records_is_bounded() {
    let dialler = Dialler::new();
    let records: Vec<_> = (0..1_000).map(|nth| (nth, 0, 5061, "many.example")).collect();
    dialler.names.serve(TRUNK, &records);
    let many: Vec<String> = (0..200).map(|last| format!("192.0.2.{last}")).collect();
    dialler.names.point("many.example", &many.iter().map(String::as_str).collect::<Vec<_>>());
    let tls = dialler.at(vec![named(None)]).await;
    assert_eq!(places(&tls).len(), 16);
    assert_eq!(dialler.names.asked().len(), 17);
}

#[tokio::test(start_paused = true)]
async fn a_name_is_asked_for_again_as_its_answer_ends_within_bounds() {
    for (lasts, asked_after) in [(0, 30), (60, 60), (86_400, 3_600)] {
        for (port, questions) in [(Some(5_061), 1), (None, 2)] {
            let dialler = Dialler::new();
            dialler.names.serve(TRUNK, &[(1, 1, 5_061, TRUNK)]);
            dialler.names.point(TRUNK, &["192.0.2.5"]);
            dialler.names.last(Duration::from_secs(lasts));
            let tls = dialler.at(vec![named(port)]).await;
            dialler.names.point(TRUNK, &["192.0.2.6"]);
            dialler.names.asked();
            let seen = || (dialler.names.asked().len(), places(&tls).remove(0));
            sleep(Duration::from_secs(asked_after - 1)).await;
            assert_eq!(seen(), (0, "192.0.2.5:5061".to_string()), "{lasts} s");
            sleep(Duration::from_secs(2)).await;
            assert_eq!(seen(), (questions, "192.0.2.6:5061".to_string()), "{lasts} s");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_name_that_is_told_no_more_leads_where_it_did_and_is_asked_for_ever_less() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let tls = dialler.at(vec![named(Some(5_061))]).await;
    for fault in [Behaves::Refuses, Behaves::Hangs, Behaves::Panics] {
        dialler.names.behave(fault);
        dialler.names.asked();
        sleep(Duration::from_secs(3_600)).await;
        let asked = dialler.names.asked().len();
        assert!((11..=18).contains(&asked), "{fault:?}: {asked} times in an hour");
        assert_eq!(places(&tls), ["192.0.2.5:5061"], "{fault:?}");
    }
    dialler.names.behave(Behaves::Answers);
    dialler.names.point(TRUNK, &[]);
    sleep(Duration::from_secs(3_600)).await;
    assert_eq!(places(&tls), ["192.0.2.5:5061"], "it has no address");
    dialler.names.point(TRUNK, &["192.0.2.6"]);
    sleep(Duration::from_secs(301)).await;
    assert_eq!(places(&tls), ["192.0.2.6:5061"]);
}

/// An outage that ends leaves nothing of its waits to the next one.
#[tokio::test(start_paused = true)]
async fn a_name_told_again_is_asked_for_soon_after_its_next_failure() {
    let dialler = Dialler::new();
    dialler.names.behave(Behaves::Refuses);
    let tls = dialler.at(vec![named(Some(5_061))]).await;
    sleep(Duration::from_secs(3_600)).await;
    dialler.names.behave(Behaves::Answers);
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    while tls.places(&name("trunk")).is_empty() {
        sleep(Duration::from_secs(1)).await;
    }
    dialler.names.behave(Behaves::Refuses);
    dialler.names.asked();
    sleep(Duration::from_secs(76)).await;
    assert_eq!(dialler.names.asked().len(), 3, "after 60 s, 5 s and 10 s");
}

/// One of two servers whose address cannot be told leaves the other.
#[tokio::test(start_paused = true)]
async fn a_server_that_leads_nowhere_hides_no_other() {
    let dialler = Dialler::new();
    dialler.names.serve(TRUNK, &[(1, 0, 5061, "gone.example"), (2, 0, 5061, "there.example")]);
    dialler.names.point("there.example", &["192.0.2.6"]);
    let tls = dialler.at(vec![named(None)]).await;
    assert_eq!(places(&tls), ["192.0.2.6:5061"]);
}

/// Who holds the zone of one peer may point it at the address of another: that
/// address goes on naming the one it is stated for.
#[tokio::test(start_paused = true)]
async fn a_name_takes_no_address_stated_for_another_peer() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.6", "192.0.2.7"]);
    dialler.names.point("other.example", &["192.0.2.7"]);
    let another = |place: Place, peer: &str| Destination { peer: name(peer), ..dialler.to(place) };
    let by_name = Place::Name { host: "Other.example".to_string(), port: Some(5_061) };
    let settings = dialler.settings(vec![
        dialler.to(named(Some(5_061))),
        another(at(6).into(), "victim"),
        another(by_name, "other"),
    ]);
    let tls = Tls::new(&settings, clock()).expect("serves");
    settled().await;
    assert_eq!(tls.named_by(at(6)), Some(name("victim")));
    assert_eq!(tls.expected(at(6)), [name("victim"), name("trunk")]);
    assert_eq!(tls.named_by(at(7)), None, "two names lead there");
}

#[tokio::test(start_paused = true)]
async fn a_name_the_new_settings_state_too_is_not_looked_up_anew() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let settings = |places: Vec<Place>| {
        dialler.settings(places.into_iter().map(|place| dialler.to(place)).collect())
    };
    let tls = dialler.at(vec![named(Some(5_061))]).await;
    dialler.names.asked();
    tls.replace(&settings(vec![named(Some(5_061)), at(9).into()])).expect("serves");
    assert_eq!(places(&tls), ["192.0.2.5:5061", "192.0.2.9:5061"], "at once");
    settled().await;
    assert_eq!(dialler.names.asked().len(), 0);

    let others = Arc::new(MemoryNames::default());
    others.behave(Behaves::Refuses);
    let by_others =
        TlsSettings { names: Some(others.clone()), ..settings(vec![named(Some(5_061))]) };
    tls.replace(&by_others).expect("serves");
    settled().await;
    assert_eq!((places(&tls), others.asked().len()), (vec!["192.0.2.5:5061".to_string()], 1));

    tls.replace(&settings(vec![at(9).into()])).expect("serves");
    others.asked();
    sleep(Duration::from_secs(7_200)).await;
    assert_eq!((dialler.names.asked().len(), others.asked().len()), (0, 0), "followed no more");
}

/// Settings may be replaced from a runtime that ends, or from none.
#[test]
fn a_name_is_followed_on_the_runtime_the_listener_was_made_on() {
    let made_on = tokio::runtime::Builder::new_current_thread();
    let made_on = { made_on }.enable_all().start_paused(true).build().expect("a runtime");
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let tls = made_on.block_on(dialler.at(vec![]));
    tls.replace(&dialler.settings(vec![dialler.to(named(Some(5_061)))])).expect("serves");
    made_on.block_on(settled());
    assert_eq!(places(&tls), ["192.0.2.5:5061"]);
}

#[tokio::test(start_paused = true)]
async fn a_name_that_cannot_be_followed_is_refused() {
    let dialler = Dialler::new();
    let refused = |settings: TlsSettings| Tls::new(&settings, clock()).err().expect("refused");
    let to = |host: &str, port| Place::Name { host: host.to_string(), port };
    let settings = |place| dialler.settings(vec![dialler.to(place)]);
    let without = TlsSettings { names: None, ..settings(named(None)) };
    assert_eq!(refused(without), SettingsRefused::NoLookup(TRUNK.to_string()));
    for place in [to("192.0.2.5", None), to("a b", None), to("", None), to(TRUNK, Some(0))] {
        let told = refused(settings(place.clone()));
        assert!(matches!(told, SettingsRefused::ServerName(_)), "{place:?}: {told}");
    }
    let twice = vec![dialler.to(named(None)), dialler.to(to("SIP.Trunk.example", None))];
    let told = refused(dialler.settings(twice));
    assert!(matches!(told, SettingsRefused::SameDestination { .. }), "{told}");
    let settings = settings(named(None));
    let elsewhere = std::thread::spawn(move || Tls::new(&settings, clock()).err());
    assert_eq!(elsewhere.join().expect("no panic"), Some(SettingsRefused::NoRuntime));
}

/// The server proves the name configured, whatever the lookup told, and its
/// connection goes on as the name leads elsewhere.
#[tokio::test(start_paused = true)]
async fn a_connection_to_a_name_is_with_the_server_configured_wherever_it_leads() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let tls = dialler.at(vec![named(Some(5_061))]).await;
    let another = dialler.carriers.issue(&Holder::of(&["sip.other.example"]));
    let refused = dialled(&tls, 5, server(&another, &another, V13)).await.0;
    assert_eq!(refused.err(), Some(Insecure::Unnamed));

    let shows = dialler.carriers.issue(&Holder::of(&[TRUNK]));
    let open = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("secured");
    let within = Duration::from_secs(1_000);
    dialler.names.point(TRUNK, &["192.0.2.6"]);
    let mut unfit = open.unfit;
    assert!(timeout(within, &mut unfit).await.is_err(), "the name leads elsewhere");
    assert_eq!(places(&tls), ["192.0.2.6:5061"]);
    tls.replace(&dialler.settings(vec![dialler.to(named(Some(5_061)))])).expect("serves");
    assert!(timeout(within, &mut unfit).await.is_err(), "judged again as it leads elsewhere");
    let other = Destination {
        server_name: "sip.other.example".to_string(),
        ..dialler.to(named(Some(5_061)))
    };
    tls.replace(&dialler.settings(vec![other])).expect("serves");
    assert!(timeout(within, &mut unfit).await.is_ok(), "another server is configured");
}

/// Says what a test makes it say, or fails.
struct Says(watch::Sender<Option<Revocation>>, watch::Sender<u64>);

impl RevocationCheck for Says {
    fn check(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }

    fn status(&self, _: &VerifiedPath<'_>, _: UnixTime) -> Revocation {
        self.0.borrow().expect("a fault in the check")
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.1.subscribe()
    }
}

/// A peer of two names is judged as the one it proves: what the other makes of its
/// certificate neither cuts it as the check fails, nor saves it once revoked.
#[tokio::test(start_paused = true)]
async fn a_peer_of_two_names_is_judged_as_the_one_it_proves() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let says = Arc::new(Says(watch::Sender::new(Some(Revocation::Clear)), watch::Sender::new(0)));
    let others = trusted("others", &TestAuthority::new("others"));
    let both = vec![trusted("carriers", &dialler.carriers), others.clone()];
    let first = Destination { authorities: both, ..dialler.to(named(Some(5_061))) };
    let other = Destination {
        place: Place::Name { host: "sip.other.example".to_string(), port: None },
        server_name: "sip.other.example".to_string(),
        authorities: vec![others],
        ..dialler.to(at(5).into())
    };
    for all in [vec![first.clone(), other.clone()], vec![other, first]] {
        says.0.send_replace(Some(Revocation::Clear));
        let settings =
            TlsSettings { revocation: Some(says.clone()), ..dialler.settings(all.clone()) };
        let tls = Tls::new(&settings, clock()).expect("serves");
        settled().await;
        let shows = dialler.carriers.issue(&Holder::of(&[TRUNK]));
        let mut unfit = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("open").unfit;
        dialler.names.point(TRUNK, &["192.0.2.6"]);
        let within = Duration::from_secs(400);
        says.0.send_replace(None);
        says.1.send_modify(|nth| *nth += 1);
        assert!(timeout(within, &mut unfit).await.is_err(), "the check fails");
        says.0.send_replace(Some(Revocation::Revoked));
        says.1.send_modify(|nth| *nth += 1);
        assert!(timeout(within, &mut unfit).await.is_ok(), "revoked");
        dialler.names.point(TRUNK, &["192.0.2.5"]);
    }
}

/// Clear until told, then in turn a fault and a revocation.
struct FailsInTurn(watch::Sender<u64>, AtomicUsize);

impl RevocationCheck for FailsInTurn {
    fn check(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }

    fn status(&self, _: &VerifiedPath<'_>, _: UnixTime) -> Revocation {
        if *self.0.borrow() == 0 {
            return Revocation::Clear;
        }
        let nth = self.1.fetch_add(1, Ordering::Relaxed);
        assert_ne!(nth % 2, 0, "a fault in the check");
        Revocation::Revoked
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

/// Of two names one certificate proves, a check that failed for one may yet clear it:
/// it is asked again, whatever it told of the other.
#[tokio::test(start_paused = true)]
async fn a_check_that_fails_for_one_name_ends_nothing() {
    let dialler = Dialler::new();
    dialler.names.point(TRUNK, &["192.0.2.5"]);
    let all = [Some(5_061), None].map(|port| dialler.to(named(port))).to_vec();
    let check = Arc::new(FailsInTurn(watch::Sender::new(0), AtomicUsize::new(0)));
    let settings = TlsSettings { revocation: Some(check.clone()), ..dialler.settings(all) };
    let tls = Tls::new(&settings, clock()).expect("serves");
    settled().await;
    let shows = dialler.carriers.issue(&Holder::of(&[TRUNK]));
    let mut unfit = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("open").unfit;
    dialler.names.point(TRUNK, &["192.0.2.6"]);
    sleep(Duration::from_secs(400)).await;
    check.0.send_replace(1);
    assert!(timeout(Duration::from_secs(400), &mut unfit).await.is_err());
    assert!(check.1.load(Ordering::Relaxed) > 1);
}

#[tokio::test(start_paused = true)]
async fn the_peers_to_stay_connected_to_are_told_as_they_change() {
    let dialler = Dialler::new();
    let kept = |peer: &str, stay_connected, last| Destination {
        peer: name(peer),
        stay_connected,
        ..dialler.to(at(last).into())
    };
    let first = vec![kept("a", true, 5), kept("a", true, 6), kept("b", false, 7)];
    let tls = Tls::new(&dialler.settings(first.clone()), clock()).expect("serves");
    let mut told = tls.kept().expect("tells");
    let read = |told: &[PeerName]| told.to_vec();
    assert_eq!(read(&told.borrow_and_update()), [name("a")]);
    tls.replace(&dialler.settings(first)).expect("serves");
    assert!(!told.has_changed().unwrap(), "the same");
    tls.replace(&dialler.settings(vec![kept("b", true, 7)])).expect("serves");
    assert!(told.has_changed().unwrap());
    assert_eq!(read(&told.borrow_and_update()), [name("b")]);
}
