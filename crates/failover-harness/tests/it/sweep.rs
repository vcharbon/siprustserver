//! The failover sweep lane (ADR-0055 §11): the base catalogue cut at every
//! turn point by every incident at both sync levels, judged by the window
//! table at each cell's measured tier and held to `failover-sweep.ratchet`.
//! Run by `just sweep`; the default lane leaves it out.
//! The quiet sweeps cut its silences, over UDP, TCP and TLS, by the loss of a worker, of a
//! link and of one of two proxies; the turn sweeps cut two shapes amid their messages by the
//! loss of a proxy (ADR-0089).

use failover_harness::sweep::catalogue::*;

failover_harness::failover_sweep! {
    ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/failover-sweep.ratchet");
    basic => Basic,
    cancel => Cancel,
    reject => Reject,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::quiet_sweep! {
    ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/quiet-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::stream_quiet_sweep! {
    tcp_quiet_sweep over Tcp, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/quiet-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::stream_quiet_sweep! {
    tls_quiet_sweep over Tls, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/quiet-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::proxy_quiet_sweep! {
    tcp_proxy_quiet_sweep over Tcp, losing: Caller, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/proxy-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::proxy_quiet_sweep! {
    tls_proxy_quiet_sweep over Tls, losing: Caller, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/proxy-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::proxy_quiet_sweep! {
    tcp_callee_proxy_quiet_sweep over Tcp, losing: Callees, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/proxy-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::proxy_quiet_sweep! {
    tls_callee_proxy_quiet_sweep over Tls, losing: Callees, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/proxy-sweep.ratchet");
    basic => Basic,
    late_cancel => LateCancel,
    late_reject => LateReject,
    slow_refusal => SlowRefusal,
    reinvite => Reinvite,
    update => Update,
    info => Info,
    prack => Prack,
    refer => Refer,
    reinvite_x_bye => CrossingBye(Crossed::Reinvite),
    update_x_bye => CrossingBye(Crossed::Update),
    info_x_bye => CrossingBye(Crossed::Info),
    refer_x_bye => CrossingBye(Crossed::Refer),
    keepalive => Keepalive,
    forked => Forked,
    media_leg => MediaServer,
}

failover_harness::proxy_turn_sweep! {
    tcp_proxy_turn_sweep over Tcp, losing: Caller, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/proxy-sweep.ratchet");
    basic => Basic,
    reinvite => Reinvite,
}

failover_harness::proxy_turn_sweep! {
    tcp_callee_proxy_turn_sweep over Tcp, losing: Callees, ratchet: concat!(env!("CARGO_MANIFEST_DIR"), "/proxy-sweep.ratchet");
    basic => Basic,
    reinvite => Reinvite,
}
