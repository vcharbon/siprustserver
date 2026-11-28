use std::collections::HashMap;

use super::*;

fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> =
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |k| map.get(k).cloned()
}

#[test]
fn unset_variables_take_the_stated_defaults() {
    let s = LinkSettings::from_lookup(lookup(&[])).expect("defaults are valid");
    assert_eq!(s.connect_timeout, Duration::from_secs(2));
    assert_eq!(s.backoff_max, Duration::from_secs(2));
    assert_eq!(s.idle_timeout, Duration::from_secs(2));
    assert_eq!(s.noop_interval, Duration::from_millis(500));
    assert_eq!(s.send_stall, Duration::from_secs(15));
    assert_eq!(s.open_timeout, Duration::from_secs(4));
    assert_eq!(s.max_connections, 64);
    assert_eq!(s.socket.keepalive_idle, Duration::from_secs(5));
    assert_eq!(s.socket.keepalive_interval, Duration::from_secs(2));
    assert_eq!(s.socket.keepalive_retries, 3);
    assert_eq!(s.socket.user_timeout, Duration::from_secs(15));
    assert_eq!(s.lookup_timeout, Duration::from_secs(2));
    assert_eq!(s.dead_peer_ttl, Duration::from_secs(60));
    assert_eq!(s.bootstrap_hard_timeout, Duration::from_secs(10));
}

#[test]
fn every_bound_is_read_from_its_variable() {
    let s = LinkSettings::from_lookup(lookup(&[
        ("B2BUA_REPL_CONNECT_TIMEOUT_MS", "1500"),
        ("B2BUA_REPL_BACKOFF_MAX_MS", "4000"),
        ("B2BUA_REPL_IDLE_TIMEOUT_MS", "9000"),
        ("B2BUA_REPL_NOOP_INTERVAL_MS", "3000"),
        ("B2BUA_REPL_SEND_STALL_MS", "8000"),
        ("B2BUA_REPL_OPEN_TIMEOUT_MS", "9500"),
        ("B2BUA_REPL_MAX_CONNECTIONS", "12"),
        ("B2BUA_REPL_KEEPALIVE_IDLE_MS", "4000"),
        ("B2BUA_REPL_KEEPALIVE_INTERVAL_MS", "1000"),
        ("B2BUA_REPL_KEEPALIVE_RETRIES", "5"),
        ("B2BUA_REPL_USER_TIMEOUT_MS", "12000"),
        ("B2BUA_REPL_LOOKUP_TIMEOUT_MS", "700"),
        ("B2BUA_REPL_DEAD_PEER_TTL_MS", "30000"),
        ("B2BUA_REPL_BOOTSTRAP_HARD_TIMEOUT_MS", "12000"),
    ]))
    .expect("valid");
    let puller = s.puller();
    assert_eq!(puller.bootstrap_hard_timeout_ms, 12_000);
    assert_eq!((puller.connect_timeout_ms, puller.idle_timeout_ms), (1500, 9000));
    assert_eq!((puller.backoff_init_ms, puller.backoff_max_ms), (100, 4000));
    assert_eq!(
        s.serve(),
        ServeConfig {
            noop_interval: Duration::from_secs(3),
            send_stall: Duration::from_secs(8),
            open_timeout: Duration::from_millis(9500),
            max_connections: 12,
        }
    );
    assert_eq!(
        s.socket,
        SocketSettings {
            keepalive_idle: Duration::from_secs(4),
            keepalive_interval: Duration::from_secs(1),
            keepalive_retries: 5,
            user_timeout: Duration::from_secs(12),
        }
    );
    assert_eq!(s.lookup_timeout, Duration::from_millis(700));
    assert_eq!(s.dead_peer_ttl_ms(), 30_000);
}

#[test]
fn a_bound_that_is_not_a_positive_integer_refuses_boot_naming_its_variable() {
    for key in [
        "B2BUA_REPL_CONNECT_TIMEOUT_MS",
        "B2BUA_REPL_BACKOFF_MAX_MS",
        "B2BUA_REPL_IDLE_TIMEOUT_MS",
        "B2BUA_REPL_NOOP_INTERVAL_MS",
        "B2BUA_REPL_SEND_STALL_MS",
        "B2BUA_REPL_OPEN_TIMEOUT_MS",
        "B2BUA_REPL_MAX_CONNECTIONS",
        "B2BUA_REPL_KEEPALIVE_IDLE_MS",
        "B2BUA_REPL_KEEPALIVE_INTERVAL_MS",
        "B2BUA_REPL_KEEPALIVE_RETRIES",
        "B2BUA_REPL_USER_TIMEOUT_MS",
        "B2BUA_REPL_LOOKUP_TIMEOUT_MS",
        "B2BUA_REPL_BOOTSTRAP_HARD_TIMEOUT_MS",
    ] {
        for bad in ["0", "-1", "soon"] {
            let e = LinkSettings::from_lookup(lookup(&[(key, bad)]))
                .expect_err("a non-positive bound refuses boot");
            assert!(e.contains(key), "{key}={bad}: msg was: {e}");
        }
    }
}

#[test]
fn an_idle_timeout_under_twice_the_noop_interval_refuses_boot() {
    for idle in ["5000", "5001", "9999"] {
        let e = LinkSettings::from_lookup(lookup(&[
            ("B2BUA_REPL_IDLE_TIMEOUT_MS", idle),
            ("B2BUA_REPL_NOOP_INTERVAL_MS", "5000"),
        ]))
        .expect_err("a quiet live stream could be left between two Noops");
        assert!(e.contains("B2BUA_REPL_IDLE_TIMEOUT_MS"), "{idle}: msg was: {e}");
    }
    let s = LinkSettings::from_lookup(lookup(&[
        ("B2BUA_REPL_IDLE_TIMEOUT_MS", "10000"),
        ("B2BUA_REPL_NOOP_INTERVAL_MS", "5000"),
    ]))
    .expect("twice the Noop interval holds");
    assert_eq!(s.idle_timeout, Duration::from_secs(10));
}

#[test]
fn a_socket_value_the_kernel_cannot_take_as_given_refuses_boot_naming_its_variable() {
    for (key, bad) in [
        ("B2BUA_REPL_KEEPALIVE_IDLE_MS", "500"),
        ("B2BUA_REPL_KEEPALIVE_IDLE_MS", "2500"),
        ("B2BUA_REPL_KEEPALIVE_IDLE_MS", "32768000"),
        ("B2BUA_REPL_KEEPALIVE_INTERVAL_MS", "1500"),
        ("B2BUA_REPL_KEEPALIVE_INTERVAL_MS", "32768000"),
        ("B2BUA_REPL_KEEPALIVE_RETRIES", "128"),
        ("B2BUA_REPL_USER_TIMEOUT_MS", "4294967296"),
    ] {
        let e = LinkSettings::from_lookup(lookup(&[(key, bad)]))
            .expect_err("a value the kernel would round or refuse");
        assert!(e.contains(key), "{key}={bad}: msg was: {e}");
    }
}

#[test]
fn a_backoff_ceiling_under_its_floor_refuses_boot() {
    let e = LinkSettings::from_lookup(lookup(&[("B2BUA_REPL_BACKOFF_MAX_MS", "50")]))
        .expect_err("a ceiling under the 100 ms floor");
    assert!(e.contains("B2BUA_REPL_BACKOFF_MAX_MS"), "msg was: {e}");
}

/// The dead-peer TTL exceeds the longest a flow blip takes to be read down
/// and pulled again (the idle timeout, the backoff ceiling and one connect),
/// so a short blip resumes warm.
#[test]
fn a_dead_peer_ttl_not_above_a_flow_blip_refuses_boot_naming_the_variables() {
    let e = LinkSettings::from_lookup(lookup(&[("B2BUA_REPL_DEAD_PEER_TTL_MS", "6000")]))
        .expect_err("6 s is the default blip itself");
    assert!(e.contains("B2BUA_REPL_DEAD_PEER_TTL_MS"), "msg was: {e}");
    assert!(e.contains("B2BUA_REPL_IDLE_TIMEOUT_MS"), "msg was: {e}");
    let e = LinkSettings::from_lookup(lookup(&[
        ("B2BUA_REPL_DEAD_PEER_TTL_MS", "8000"),
        ("B2BUA_REPL_IDLE_TIMEOUT_MS", "9000"),
    ]))
    .expect_err("a raised idle timeout raises the floor");
    assert!(e.contains("B2BUA_REPL_DEAD_PEER_TTL_MS"), "msg was: {e}");
    assert!(LinkSettings::from_lookup(lookup(&[("B2BUA_REPL_DEAD_PEER_TTL_MS", "6001")])).is_ok());
}

/// The freeze gap is at most the idle timeout and the router age a backup
/// reads as live: a longer one would let a backup confirm a death across a
/// freeze the thaw fence does not read as one.
#[test]
fn a_freeze_gap_a_backup_could_confirm_a_death_across_refuses_boot() {
    let e = LinkSettings::from_lookup(lookup(&[("B2BUA_FREEZE_GAP_MS", "2001")]))
        .expect_err("past the router age a backup reads as live");
    assert!(e.contains("B2BUA_FREEZE_GAP_MS"), "msg was: {e}");
    let e = LinkSettings::from_lookup(lookup(&[
        ("B2BUA_FREEZE_GAP_MS", "1500"),
        ("B2BUA_REPL_IDLE_TIMEOUT_MS", "1200"),
        ("B2BUA_REPL_NOOP_INTERVAL_MS", "500"),
    ]))
    .expect_err("past the idle timeout");
    assert!(e.contains("B2BUA_REPL_IDLE_TIMEOUT_MS"), "msg was: {e}");
    let settings =
        LinkSettings::from_lookup(lookup(&[("B2BUA_FREEZE_GAP_MS", "1000")])).expect("inside both");
    assert_eq!(settings.thaw().freeze_gap, Duration::from_millis(1000));
}
