//! A pair the network refuses is passed over for the next free pair: the port
//! of it the relay did bind is unbound again, and the side gets the next pair
//! that binds. Only a range no pair of which binds refuses the allocation.

use media_relay::{AllocateFailure, SideGrant};
use media_relay_core::{SessionId, Side};
use sip_net::{BindErrorReason, BindUdpOpts};

use crate::keyring::{on_both, Media};
use crate::scene::{recorded, Scene, FIRST_PORT, PAIRS, SESSION};

on_both!(
    a_refused_rtcp_bind_unbinds_the_rtp_port_and_passes_the_pair_over,
    one_squatted_port_refuses_no_allocation_while_other_pairs_are_free,
    a_range_no_pair_of_which_binds_answers_the_last_refusal_and_holds_nothing
);

/// Side A of `session` opened.
async fn opened(scene: &Scene, session: SessionId) -> Result<SideGrant, AllocateFailure> {
    scene.relay.open_secured(session, "allocate", Side::A, scene.keys.suites()).await
}

async fn a_refused_rtcp_bind_unbinds_the_rtp_port_and_passes_the_pair_over(media: Media) {
    let scene = Scene::of(media, "relay-allocate-refused-rtcp");
    let net = recorded(&scene.h);
    let squatter = net.bind_udp(BindUdpOpts::new(scene.at(FIRST_PORT + 1), 8)).await.unwrap();

    let ports = opened(&scene, SESSION).await;
    assert_eq!(
        ports.ok().map(|grant| grant.ports.rtp),
        Some(FIRST_PORT + 2),
        "the next pair binds"
    );
    let status = scene.relay.status().await.unwrap();
    assert_eq!(status.counters.free_pairs, usize::from(PAIRS) - 1);
    let rtp = net.bind_udp(BindUdpOpts::new(scene.at(FIRST_PORT), 8)).await;
    assert!(rtp.is_ok(), "the RTP port of the refused pair is free again");
    drop(rtp);
    drop(squatter);

    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

async fn one_squatted_port_refuses_no_allocation_while_other_pairs_are_free(media: Media) {
    let scene = Scene::of(media, "relay-allocate-squatted-rtp");
    let net = recorded(&scene.h);
    let squatter = net.bind_udp(BindUdpOpts::new(scene.at(FIRST_PORT), 8)).await.unwrap();

    let first = opened(&scene, SESSION).await;
    assert_eq!(first.ok().map(|grant| grant.ports.rtp), Some(FIRST_PORT + 2));
    let second = opened(&scene, SessionId(2)).await;
    assert_eq!(second.ok().map(|grant| grant.ports.rtp), Some(FIRST_PORT + 4));
    drop(squatter);

    scene.relay.release(SESSION).await.unwrap();
    scene.relay.release(SessionId(2)).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}

async fn a_range_no_pair_of_which_binds_answers_the_last_refusal_and_holds_nothing(media: Media) {
    let scene = Scene::sized(media, "relay-allocate-all-refused", 2);
    let net = recorded(&scene.h);
    let rtp = net.bind_udp(BindUdpOpts::new(scene.at(FIRST_PORT), 8)).await.unwrap();
    let rtcp = net.bind_udp(BindUdpOpts::new(scene.at(FIRST_PORT + 3), 8)).await.unwrap();

    let refused = opened(&scene, SESSION).await;
    let Err(AllocateFailure::Bind(error)) = refused else {
        panic!("no pair binds: {refused:?}");
    };
    assert_eq!(
        (error.addr, error.reason),
        (scene.at(FIRST_PORT + 3), BindErrorReason::AlreadyBound)
    );
    assert!(scene.relay.query(SESSION).await.unwrap().is_none(), "no session is held");
    assert_eq!(scene.relay.status().await.unwrap().counters.free_pairs, 2);
    let freed = net.bind_udp(BindUdpOpts::new(scene.at(FIRST_PORT + 2), 8)).await;
    assert!(freed.is_ok(), "the RTP port of the second pair is free again");
    drop((freed, rtp, rtcp));

    let grant = opened(&scene, SESSION).await.unwrap();
    assert_eq!(
        grant.ports.rtp, FIRST_PORT,
        "with the squatters gone the pair set aside first binds"
    );
    scene.relay.release(SESSION).await.unwrap();
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
