//! An open connection is judged again: as the settings change, and from time to
//! time.

use std::time::Duration;

use sip_net::stream::{Insecure, Unfit};
use sip_tls::{Tls, TlsSettings};
use sip_tls_testkit::{Holder, Issued, DAY, NOW};
use tokio::time::timeout;

use crate::setup::*;

async fn connected(tls: &Tls, issued: &Issued) -> Unfit {
    met(tls, at(7), HERE, client(issued)).await.0.expect("secured").unfit
}

/// Whether `unfit` tells the connection must end within `seconds`.
async fn ends_within(unfit: &mut Unfit, seconds: u64) -> bool {
    timeout(Duration::from_secs(seconds), unfit).await.is_ok()
}

#[tokio::test(start_paused = true)]
async fn a_peer_is_cut_once_the_settings_accept_it_no_more() {
    let world = World::new();
    let shows = world.a_box();
    let revoked = world.customers.revoked(&[shows.serial()], NOW + DAY);
    type Change<'a> = Box<dyn Fn(&mut TlsSettings) + 'a>;
    let cases: Vec<(&str, bool, Change<'_>)> = vec![
        ("nothing changed", false, Box::new(|_| {})),
        ("another own certificate", false, Box::new(|s| s.own = world.settings().own)),
        (
            "its authority is trusted no more",
            true,
            Box::new(|s| {
                s.authorities = vec![trusted("customers", &world.ours)];
            }),
        ),
        (
            "its name is no peer's",
            true,
            Box::new(|s| {
                s.policy = peers(&[("b.boxes.example", "customers")]);
            }),
        ),
        (
            "it is revoked",
            true,
            Box::new(|s| {
                let authority = trusted("customers", &world.customers);
                s.authorities =
                    vec![authority.with_revocation_lists(vec![revoked.clone()]).unwrap()];
            }),
        ),
    ];
    for (what, cut, change) in cases {
        let tls = world.tls();
        let mut open = connected(&tls, &shows).await;
        assert!(!ends_within(&mut open, 2).await, "{what}");
        let mut settings = world.settings();
        change(&mut settings);
        tls.replace(&settings).expect("serves");
        assert_eq!(ends_within(&mut open, 6).await, cut, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_whose_certificate_ends_is_cut() {
    let world = World::new();
    let dates = (NOW - DAY, NOW + 3_600);
    let holder = Holder { dates, ..Holder::of(&["a.boxes.example"]) };
    let tls = world.tls();
    let mut open = connected(&tls, &world.customers.issue(&holder)).await;
    assert!(!ends_within(&mut open, 3_590).await);
    assert!(ends_within(&mut open, 320).await);
}

/// A list its authority did not renew in time refuses new connections and ends
/// none.
#[tokio::test(start_paused = true)]
async fn a_revocation_list_out_of_date_ends_no_open_connection() {
    let world = World::new();
    let list = world.customers.revoked(&[], NOW + 600);
    let authority = trusted("customers", &world.customers);
    let mut settings = world.settings();
    settings.authorities = vec![authority.with_revocation_lists(vec![list]).expect("reads")];
    let tls = Tls::new(&settings, clock()).expect("serves");
    let shows = world.a_box();
    let mut open = connected(&tls, &shows).await;
    assert!(!ends_within(&mut open, 7_200).await);
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::RevocationUnknown));
}

#[tokio::test(start_paused = true)]
async fn settings_refused_change_nothing() {
    let world = World::new();
    let (tls, shows) = (world.tls(), world.a_box());
    let mut open = connected(&tls, &shows).await;
    let mut settings = world.settings();
    settings.authorities = vec![trusted("customers", &world.ours)];
    settings.judged_every = Duration::ZERO;
    assert!(tls.replace(&settings).is_err());
    assert!(!ends_within(&mut open, 10).await);
    assert_eq!(verdict(&tls, &shows).await.as_deref(), Ok("a.boxes.example"));
}

/// Settings replaced between a peer's handshake and its first message still
/// judge it.
#[tokio::test(start_paused = true)]
async fn a_connection_made_under_the_old_settings_is_judged_under_the_new() {
    let world = World::new();
    let tls = world.tls();
    let mut open = connected(&tls, &world.a_box()).await;
    let mut settings = world.settings();
    settings.policy = peers(&[("b.boxes.example", "customers")]);
    tls.replace(&settings).expect("serves");
    assert!(ends_within(&mut open, 1).await);
}
