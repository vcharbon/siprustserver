//! The boot configuration read through a scripted lookup: plain `#[test]`s, no
//! process env, no runtime.

use std::net::Ipv4Addr;

use super::*;

fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: std::collections::HashMap<String, String> =
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |key| map.get(key).cloned()
}

/// A complete, valid single-face boot with a fixed pool; each `extra` pair
/// replaces the base pair of its key or adds one.
fn boot(extra: &[(&str, &str)]) -> Result<ProxyConfig, Vec<String>> {
    let mut pairs = vec![
        ("PROXY_LISTEN", "127.0.0.1:5060"),
        ("PROXY_WORKERS", "w0@10.0.0.1:5060"),
        ("PROXY_HMAC_KEY", "0123456789abcdef0123456789abcdef"),
    ];
    pairs.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
    pairs.extend_from_slice(extra);
    ProxyConfig::from_lookup(&lookup(&pairs), &|| None)
}

#[test]
fn a_complete_boot_is_accepted() {
    let cfg = boot(&[]).expect("valid");
    assert_eq!(cfg.listen, "127.0.0.1:5060".parse().unwrap());
    assert_eq!(cfg.workers, WorkerSource::Static("w0@10.0.0.1:5060".into()));
}

/// The slow axis and the supervision answer read their defaults; a slow
/// window shorter than the reply window, or one that would lengthen a verdict
/// on silence, is refused naming every variable it involves, and so is a
/// recovery of no probe and a supervision answer neither auto nor off.
#[test]
fn the_slow_axis_is_read_and_its_incoherent_sets_refused() {
    let cfg = boot(&[]).expect("valid");
    assert_eq!((cfg.probe.slow_window_ms, cfg.probe.recover_probes), (2_000, 3));
    assert!(cfg.local_options, "auto by default");
    let cfg = boot(&[("PROXY_LOCAL_OPTIONS", "off")]).expect("valid");
    assert!(!cfg.local_options);
    let cfg = boot(&[("HEALTH_SLOW_WINDOW_MS", "2600")]).expect("the bound itself fits");
    assert_eq!(cfg.probe.slow_window_ms, 2_600);
    let named = |errors: &[String], keys: &[&str]| {
        errors.iter().any(|e| keys.iter().all(|k| e.contains(k)))
    };
    let errors = boot(&[("HEALTH_SLOW_WINDOW_MS", "1599")]).expect_err("inside the reply window");
    assert!(named(&errors, &["HEALTH_SLOW_WINDOW_MS", "HEALTH_TIMEOUT_MS"]), "{errors:?}");
    let errors = boot(&[("HEALTH_SLOW_WINDOW_MS", "2601")]).expect_err("lengthens a verdict");
    let all =
        ["HEALTH_SLOW_WINDOW_MS", "HEALTH_THRESHOLD", "HEALTH_INTERVAL_MS", "HEALTH_TIMEOUT_MS"];
    assert!(named(&errors, &all), "{errors:?}");
    for (key, bad) in [("HEALTH_RECOVER_PROBES", "0"), ("PROXY_LOCAL_OPTIONS", "on")] {
        let errors = boot(&[(key, bad)]).expect_err(key);
        assert!(named(&errors, &[key]), "{key}={bad}: {errors:?}");
    }
}

/// The stuck-poll threshold takes 100..=600000 ms, 10 s by default.
#[test]
fn the_stuck_poll_threshold_is_bounded() {
    assert_eq!(boot(&[]).expect("valid").stuck_poll_cpu, Duration::from_secs(10));
    let cfg = boot(&[("PROXY_STUCK_POLL_CPU_MS", "200")]).expect("valid");
    assert_eq!(cfg.stuck_poll_cpu, Duration::from_millis(200));
    for bad in ["0", "99", "600001"] {
        let errors = boot(&[("PROXY_STUCK_POLL_CPU_MS", bad)]).expect_err(bad);
        assert!(errors.iter().any(|e| e.contains("PROXY_STUCK_POLL_CPU_MS")), "{errors:?}");
    }
}

/// The branch memo's bounds default to the design working set and take any
/// positive count; zero is refused.
#[test]
fn the_branch_memo_bounds_are_read() {
    let cfg = boot(&[]).expect("valid");
    assert_eq!(cfg.branch_memo, sip_proxy::cancel_lru::MemoBounds::default());
    let cfg = boot(&[
        ("PROXY_BRANCH_MEMO_MAX_ENTRIES", "100000"),
        ("PROXY_BRANCH_MEMO_MAX_BYTES", "8589934592"),
        ("PROXY_BRANCH_MEMO_MEAN_RING_MS", "20000"),
        ("PROXY_INVITE_TXN_TIMEOUT_SEC", "210"),
        ("PROXY_BRANCH_MEMO_INVITES_PER_CALL", "2.5"),
    ])
    .expect("valid");
    let memo = cfg.branch_memo;
    assert_eq!((memo.max_entries, memo.max_bytes), (100_000, 8 << 30));
    assert_eq!((memo.mean_ring_ms, memo.invite_ttl_ms), (20_000, 242_000));
    assert_eq!(memo.invites_per_call_milli, 2_500);
    let errors = boot(&[("PROXY_BRANCH_MEMO_MAX_BYTES", "0")]).expect_err("zero bytes");
    assert!(errors.iter().any(|e| e.contains("PROXY_BRANCH_MEMO_MAX_BYTES")), "{errors:?}");
    let errors = boot(&[("PROXY_BRANCH_MEMO_INVITES_PER_CALL", "1.5")]).expect_err("one leg");
    assert!(errors.iter().any(|e| e.contains("PROXY_BRANCH_MEMO_INVITES_PER_CALL")), "{errors:?}");
}

/// Each `LB_*` value replaces exactly its field; a coherent set boots.
#[test]
fn lb_overrides_replace_their_fields() {
    let cfg = boot(&[
        ("LB_ELU_SOFT", "0.3"),
        ("LB_ELU_HARD", "0.45"),
        ("LB_ELU_CRITICAL", "0.6"),
        ("LB_BAND_HYSTERESIS", "0.05"),
        ("LB_AIMD_DECREASE_FACTOR", "0.4"),
        ("LB_AIMD_INCREASE_STEP_CPS", "25"),
        ("LB_AIMD_COOLDOWN_TICKS", "3.5"),
        ("LB_CAP_INITIAL_CPS", "120"),
        ("LB_CAP_CEILING_CPS", "150"),
        ("LB_CAP_FLOOR_CPS", "2"),
    ])
    .expect("coherent overrides boot");
    assert_eq!(cfg.observer.elu_soft, 0.3);
    assert_eq!(cfg.observer.elu_hard, 0.45);
    assert_eq!(cfg.observer.elu_critical, 0.6);
    assert_eq!(cfg.observer.band_hysteresis, 0.05);
    assert_eq!(cfg.observer.aimd_decrease_factor, 0.4);
    assert_eq!(cfg.observer.aimd_increase_step_cps, 25.0);
    assert_eq!(cfg.observer.aimd_cooldown_ticks, 3.5);
    assert_eq!(cfg.observer.cap_initial_cps, 120.0);
    assert_eq!(cfg.observer.cap_ceiling_cps, 150.0);
    assert_eq!(cfg.observer.cap_floor_cps, 2.0);
}

#[test]
fn an_initial_cap_above_the_ceiling_refuses_the_boot() {
    refused(&[("LB_CAP_INITIAL_CPS", "300")], "cap_initial_cps");
}

/// A cooldown shorter than one probe cycle (1000 + 1600 ms) refuses the boot.
#[test]
fn a_cooldown_shorter_than_a_probe_cycle_refuses_the_boot() {
    refused(&[("LB_AIMD_COOLDOWN_TICKS", "2")], "aimd cooldown");
}

#[test]
fn lb_overrides_that_reverse_the_bands_refuse_the_boot() {
    let e = boot(&[("LB_ELU_SOFT", "0.8"), ("LB_ELU_HARD", "0.5"), ("LB_ELU_CRITICAL", "0.3")])
        .expect_err("reversed bands");
    assert!(e.join("\n").contains("elu_soft < elu_hard < elu_critical"), "{e:?}");
}

fn refused(extra: &[(&str, &str)], key: &str) -> Vec<String> {
    let errors = boot(extra).expect_err("the boot must be refused");
    assert!(errors.iter().any(|e| e.contains(key)), "no problem names {key}: {errors:?}");
    errors
}

#[test]
fn a_malformed_value_refuses_the_boot() {
    refused(&[("HEALTH_INTERVAL_MS", "1s")], "HEALTH_INTERVAL_MS");
}

#[test]
fn an_lb_override_that_does_not_parse_refuses_the_boot() {
    refused(&[("LB_ELU_CRITICAL", "not-a-number")], "LB_ELU_CRITICAL");
}

#[test]
fn an_empty_value_refuses_the_boot() {
    refused(&[("HEALTH_TIMEOUT_MS", "")], "HEALTH_TIMEOUT_MS");
}

#[test]
fn an_out_of_range_value_refuses_the_boot() {
    refused(&[("LB_AIMD_DECREASE_FACTOR", "1.5")], "LB_AIMD_DECREASE_FACTOR");
}

#[test]
fn an_empty_namespace_refuses_the_boot() {
    let get = lookup(&[
        ("PROXY_LISTEN", "127.0.0.1:5060"),
        ("PROXY_HMAC_KEY", "0123456789abcdef0123456789abcdef"),
        ("PROXY_NAMESPACE", ""),
        ("POD_NAMESPACE", "lab"),
    ]);
    let errors = ProxyConfig::from_lookup(&get, &|| Some("lab".into())).expect_err("refused");
    assert!(errors.iter().any(|e| e.contains("PROXY_NAMESPACE")), "{errors:?}");
}

#[test]
fn an_unspecified_listen_address_without_an_advertise_refuses_the_boot() {
    refused(&[("PROXY_LISTEN", "0.0.0.0:5060")], "PROXY_ADVERTISE");
}

#[test]
fn a_name_as_a_bind_address_refuses_the_boot() {
    refused(&[("PROXY_LISTEN", "localhost:5060")], "PROXY_LISTEN");
}

#[test]
fn a_missing_cookie_signing_key_refuses_the_boot() {
    let get = lookup(&[("PROXY_LISTEN", "127.0.0.1:5060"), ("PROXY_WORKERS", "w0@10.0.0.1:5060")]);
    let errors = ProxyConfig::from_lookup(&get, &|| None).expect_err("refused");
    assert!(errors.iter().any(|e| e.contains("PROXY_HMAC_KEY")), "{errors:?}");
}

/// The cookie key holds at least SHA-256's 32-byte output: 31 bytes refuse the
/// boot, 32 boot.
#[test]
fn a_cookie_signing_key_shorter_than_the_hash_output_refuses_the_boot() {
    let errors = boot(&[("PROXY_HMAC_KEY", &"k".repeat(31))]).expect_err("31 bytes");
    assert!(
        errors.iter().any(|e| e == "PROXY_HMAC_KEY must be at least 32 bytes (got 31)"),
        "{errors:?}"
    );
    let cfg = boot(&[("PROXY_HMAC_KEY", &"k".repeat(32))]).expect("32 bytes");
    assert_eq!(cfg.hmac_key, "k".repeat(32));
}

/// A dual-face proxy binds each face to its own address: a wildcard bind
/// would deliver external-plane datagrams to the trusted internal socket.
#[test]
fn a_dual_face_wildcard_bind_refuses_the_boot() {
    let dual = [("PROXY_LISTEN_EXT", "192.0.2.250:5060")];
    boot(&dual).expect("exact binds on both faces boot");
    let internal =
        [dual[0], ("PROXY_LISTEN", "0.0.0.0:5060"), ("PROXY_ADVERTISE", "10.0.0.9:5060")];
    refused(&internal, "PROXY_LISTEN 0.0.0.0:5060");
    let external =
        [("PROXY_LISTEN_EXT", "0.0.0.0:5060"), ("PROXY_ADVERTISE_EXT", "192.0.2.250:5060")];
    refused(&external, "PROXY_LISTEN_EXT 0.0.0.0:5060");
}

#[test]
fn the_debug_address_defaults_to_loopback_and_refuses_any_other() {
    assert_eq!(boot(&[]).expect("valid").debug, "127.0.0.1:9097".parse().unwrap());
    for v6 in ["[::1]:19097", "::1:19097"] {
        let cfg = boot(&[("PROXY_DEBUG", v6)]).expect("loopback");
        assert_eq!(cfg.debug, "[::1]:19097".parse().unwrap());
    }
    for address in ["0.0.0.0:9097", "[::]:9097", "10.0.0.9:9097", "fd00::9:9097"] {
        refused(&[("PROXY_DEBUG", address)], "PROXY_DEBUG");
    }
    refused(&[("PROXY_DEBUG", "localhost:9097")], "PROXY_DEBUG");
}

/// The probe server's address takes the node's IPv6 address as the chart's
/// `$(HOST_IP):9090` expands it, with no brackets.
#[test]
fn the_metrics_address_reads_an_ipv6_address_without_brackets() {
    let cfg = boot(&[("PROXY_METRICS", "2001:db8::9:9090")]).expect("valid");
    assert_eq!(cfg.metrics, "[2001:db8::9]:9090".parse().unwrap());
}

/// The cluster key holds at least SHA-256's 32-byte output: 31 bytes refuse
/// the boot, 32 boot.
#[test]
fn a_cluster_key_out_of_its_bounds_refuses_the_boot() {
    let errors = boot(&[("PROXY_CLUSTER_KEY", &"k".repeat(31))]).expect_err("31 bytes");
    assert!(
        errors.iter().any(|e| e == "PROXY_CLUSTER_KEY must hold 32 to 64 bytes, got 31"),
        "{errors:?}"
    );
    let cfg = boot(&[("PROXY_CLUSTER_KEY", &"k".repeat(32))]).expect("32 bytes");
    assert!(cfg.cluster_key.is_some());
}

#[test]
fn the_cluster_key_is_optional() {
    let cfg = boot(&[]).expect("boots");
    assert!(cfg.cluster_key.is_none(), "no key: no dead notice");
    let cfg = boot(&[("PROXY_CLUSTER_KEY", "0123456789abcdef0123456789abcdef")]).expect("boots");
    assert!(cfg.cluster_key.is_some());
}

/// The external face check: an interface and its next hops, next hops only
/// with an interface, an interface name that names no path elsewhere.
#[test]
fn the_external_face_check_is_read() {
    assert_eq!(boot(&[]).expect("valid").external_face_check, None);
    let cfg =
        boot(&[("PROXY_EXT_INTERFACE", "eth1"), ("PROXY_EXT_NEXT_HOPS", "192.0.2.1, 192.0.2.2")])
            .expect("valid");
    let face = cfg.external_face_check.expect("a face check");
    assert_eq!(face.interface, "eth1");
    assert_eq!(face.next_hops, vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]);
    let errors = boot(&[("PROXY_EXT_NEXT_HOPS", "192.0.2.1")]).expect_err("no interface");
    assert!(errors.iter().any(|e| e.contains("PROXY_EXT_INTERFACE")), "{errors:?}");
    let errors = boot(&[("PROXY_EXT_INTERFACE", "../x")]).expect_err("a path");
    assert!(errors.iter().any(|e| e.contains("PROXY_EXT_INTERFACE")), "{errors:?}");
    let errors = boot(&[("PROXY_EXT_INTERFACE", "eth1"), ("PROXY_EXT_NEXT_HOPS", "tor")])
        .expect_err("not an address");
    assert!(errors.iter().any(|e| e.contains("PROXY_EXT_NEXT_HOPS")), "{errors:?}");
}

/// The isolation window defaults to 2 s and must hold one probe interval and
/// the first retransmission; below that the boot is refused naming both.
#[test]
fn the_isolation_window_holds_a_probe_interval_and_its_first_retransmission() {
    assert_eq!(boot(&[]).expect("valid").isolation_window, Duration::from_millis(2_000));
    boot(&[("HEALTH_INTERVAL_MS", "1500"), ("HEALTH_ISOLATION_MS", "2000")]).expect("at the floor");
    let errors = boot(&[("HEALTH_INTERVAL_MS", "1501"), ("HEALTH_ISOLATION_MS", "2000")])
        .expect_err("below the floor");
    assert!(
        errors.iter().any(
            |e| e.contains("HEALTH_ISOLATION_MS=2000") && e.contains("HEALTH_INTERVAL_MS=1501")
        ),
        "{errors:?}"
    );
}

#[test]
fn no_exemption_is_stated_unless_a_boot_names_one() {
    assert!(boot(&[]).expect("valid").parser_limits.exemptions.is_empty());
}

/// A name no exemption has refuses the boot, naming the variable: a typo never
/// reads as a setting.
#[test]
fn an_exemption_no_name_matches_refuses_the_boot() {
    let refused = boot(&[("SIP_EXEMPTIONS", "not-an-exemption")]).expect_err("refused");
    assert!(
        refused.iter().any(|e| e.contains("SIP_EXEMPTIONS") && e.contains("not-an-exemption")),
        "{refused:?}"
    );
    for blank in ["", ",", " , "] {
        let refused = boot(&[("SIP_EXEMPTIONS", blank)]).expect_err("refused");
        assert!(refused.iter().any(|e| e.contains("SIP_EXEMPTIONS")), "{blank:?}: {refused:?}");
    }
}

/// A configured address is an RFC 3261 `hostport`: an IPv6 host written
/// bracketed is held bare, the form a Via or Record-Route brackets once; the
/// unbracketed form, whose port no reader can tell, refuses the boot.
#[test]
fn a_configured_ipv6_address_is_read_bracketed_only() {
    let advertise = ("PROXY_ADVERTISE", "[2001:db8::1]:5060");
    let prewarm = ("PROXY_RESOLVER_PREWARM", "[2001:db8::9]:5070, peer.example.net:5060");
    let cfg = boot(&[advertise, prewarm]).expect("valid");
    assert_eq!(cfg.advertise, ProxyAddr::new("2001:db8::1", 5060));
    let peer = ProxyAddr::new("peer.example.net", 5060);
    assert_eq!(cfg.prewarm, vec![ProxyAddr::new("2001:db8::9", 5070), peer]);
    refused(&[("PROXY_ADVERTISE", "2001:db8::1:5060")], "PROXY_ADVERTISE");
    refused(&[("PROXY_RESOLVER_PREWARM", "2001:db8::9:5070")], "PROXY_RESOLVER_PREWARM");
}

const RANKED: [(&str, &str); 5] = [
    ("PROXY_RANK_NODES", "n1, n2"),
    ("PROXY_NODE_NAME", "n2"),
    ("PROXY_RANK_ADVERTISEMENTS", "vip-in,vip-out"),
    ("PROXY_RANK_NAMESPACE", "lb"),
    ("PROXY_RANK_WORKERS", "3"),
];

#[test]
fn the_route_rank_is_read_from_the_nodes_order() {
    assert_eq!(boot(&[]).expect("valid").route_rank, None);
    let rank = boot(&RANKED).expect("valid").route_rank.expect("ranked");
    assert_eq!(rank.namespace, "lb");
    assert_eq!(rank.advertisements, ["vip-in-n2", "vip-out-n2"]);
    let rule = rank.rule;
    assert_eq!((rule.index, rule.nodes, rule.workers), (1, 2, 3));
    assert_eq!(rule.hold, Duration::from_secs(8));
}

/// Each variable the nodes' list needs is refused by name when missing, and
/// so is a list that does not name this node.
#[test]
fn an_incomplete_route_rank_is_refused() {
    for (missing, _) in &RANKED[1..] {
        let rest: Vec<_> = RANKED.iter().copied().filter(|(k, _)| k != missing).collect();
        let errors = boot(&rest).expect_err(missing);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains(missing), "{errors:?}");
    }
    let mut other = RANKED;
    other[1].1 = "n3";
    let errors = boot(&other).expect_err("another node");
    assert!(errors[0].contains("n3") && errors[0].contains("n1"), "{errors:?}");
}
