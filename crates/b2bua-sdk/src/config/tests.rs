use super::*;

#[test]
fn default_config_validates() {
    assert!(B2buaConfig::default().validate().is_ok());
}

/// A worker's own advertisement naming a method the stack refuses or a tag it
/// withholds is refused, naming each; one naming only what it serves passes.
/// An extension method is refused too, so no `405` the worker sends lists
/// the method it refuses.
#[test]
fn an_own_advertisement_naming_what_the_stack_does_not_serve_is_refused() {
    use sip_message::generators::CapabilitySet;
    use sip_message::header::{Allow, Supported};
    let node = |allow: &[&str], supported: &[&str]| B2buaConfig {
        node_capabilities: CapabilitySet::new(
            Allow::of(allow.iter().copied()),
            Supported::of(supported.iter().copied()),
        ),
        ..Default::default()
    };
    assert!(node(&["INVITE", "ACK", "BYE", "MESSAGE"], &["100rel"]).validate().is_ok());
    let e = node(&["INVITE", "SUBSCRIBE"], &["replaces"]).validate().expect_err("unserved");
    assert!(e.contains("node_capabilities names SUBSCRIBE, replaces"), "{e}");
    let e = node(&["INVITE", "FROB"], &[]).validate().expect_err("an extension method");
    assert!(e.contains("node_capabilities names FROB"), "{e}");
    let minted = B2buaConfig {
        minted_final_advertisement: CapabilitySet::new(
            Allow::of(["PUBLISH"]),
            Supported::of(["100rel"]),
        ),
        ..Default::default()
    };
    let e = minted.validate().expect_err("unserved");
    assert!(e.contains("minted_final_advertisement names PUBLISH"), "{e}");
}

/// A bound on an entry's header text that cannot hold a line of every captured
/// name and one whole value, in either list, or a value bound of nothing, is
/// refused naming its variable; with the ring off nothing is captured and
/// nothing refused.
#[test]
fn a_capture_bound_no_entry_can_keep_its_names_in_is_refused() {
    let checked = |message_ring, value_bytes, entry_bytes| {
        let cdr = CdrConfig {
            message_ring,
            captured_headers: vec!["Allow".into()],
            final_response_headers: Some(vec!["Allow".into(), "Privacy".into()]),
            capture_limits: CaptureLimits { value_bytes, entry_bytes },
            ..Default::default()
        };
        B2buaConfig { cdr, ..Default::default() }.validate()
    };
    let least = (5 + 32) + (7 + 32) + 100;
    assert_eq!(checked(4, 100, least), Ok(()));
    let e = checked(4, 100, least - 1).expect_err("one byte short");
    assert!(e.contains("B2BUA_CDR_HEADER_ENTRY_BYTES"), "{e}");
    let e = checked(4, 0, least).expect_err("no value kept");
    assert!(e.contains("B2BUA_CDR_HEADER_VALUE_BYTES"), "{e}");
    assert_eq!(checked(0, 0, 0), Ok(()));
}

/// An owned origin's username is one or more visible ASCII characters, no
/// space (RFC 4566 §5.2): `-` and a token pass; an empty one, one with a
/// space and one with a control character are refused.
#[test]
fn an_owned_origin_states_a_username_rfc_4566_allows() {
    let with = |username: &str| {
        let owned =
            crate::leg_origin::OwnedOrigin { username: username.to_string(), ..Default::default() };
        let c = B2buaConfig {
            leg_origin: crate::leg_origin::LegOrigin::Owned(owned),
            ..Default::default()
        };
        c.validate()
    };
    assert!(with("-").is_ok());
    assert!(with("b2bua").is_ok());
    for refused in ["", "two words", "tab\there"] {
        let e = with(refused).expect_err("a username RFC 4566 refuses");
        assert!(e.contains("leg_origin username"), "{e}");
    }
}

#[test]
fn the_limiter_refresh_and_release_queue_bounds_are_checked() {
    let with = |f: fn(&mut B2buaConfig)| {
        let mut c = B2buaConfig::default();
        f(&mut c);
        c.validate()
    };
    let e = with(|c| c.limiter_refresh_sec = 0).expect_err("zero refresh period");
    assert!(e.contains("LIMITER_REFRESH_SECONDS=0"), "{e}");
    let e = with(|c| c.limiter_refresh_batch_ms = 0).expect_err("zero tick");
    assert!(e.contains("LIMITER_REFRESH_BATCH_MS=0"), "{e}");
    let e = with(|c| c.limiter_refresh_batch_ms = 40_000).expect_err("tick at the period");
    assert!(e.contains("LIMITER_REFRESH_BATCH_MS=40000"), "{e}");
    assert!(
        with(|c| c.limiter_refresh_sec = 600).is_ok(),
        "the lease is the limiter's: boot does not know it"
    );
    let e = with(|c| c.limiter_refresh_batch_max = 0).expect_err("zero batch");
    assert!(e.contains("LIMITER_REFRESH_BATCH_MAX=0"), "{e}");
    let e = with(|c| c.limiter_release_queue_cap = 0).expect_err("zero cap");
    assert!(e.contains("LIMITER_RELEASE_QUEUE_CAP=0"), "{e}");
}

/// A refresh tick past `i64::MAX` ms is past every refresh period, not a
/// negative one.
#[test]
fn a_refresh_tick_beyond_i64_is_refused() {
    let c = B2buaConfig { limiter_refresh_batch_ms: u64::MAX, ..B2buaConfig::default() };
    let e = c.validate().expect_err("a tick past i64::MAX ms");
    assert!(e.contains(&format!("LIMITER_REFRESH_BATCH_MS={}", u64::MAX)), "{e}");
}

/// New calls hold half the handler permits and stop 5 % below the queue
/// cap by default; each share is a bounded percentage.
#[test]
fn the_new_call_thresholds_are_shares_of_their_pools() {
    let c = B2buaConfig::default();
    assert_eq!((c.new_call_permits(), c.new_call_queue_headroom()), (512, 10_000));
    let tiny = B2buaConfig { event_dispatch_concurrency: 1, per_call_queue_cap: 1, ..c.clone() };
    assert_eq!(
        (tiny.new_call_permits(), tiny.new_call_queue_headroom()),
        (1, 0),
        "a new call keeps one permit and the last queue"
    );
    for (share, headroom, ok) in [(1, 0, true), (100, 99, true), (0, 5, false), (101, 5, false)] {
        let c = B2buaConfig {
            new_call_permit_share_percent: share,
            new_call_queue_headroom_percent: headroom,
            ..Default::default()
        };
        assert_eq!(c.validate().is_ok(), ok, "share {share} headroom {headroom}");
    }
    let c = B2buaConfig { new_call_queue_headroom_percent: 100, ..Default::default() };
    let e = c.validate().expect_err("a headroom of the whole cap");
    assert!(e.contains("B2BUA_NEW_CALL_QUEUE_HEADROOM_PCT=100"), "{e}");
}

#[test]
fn rejects_nonpositive_or_nan_panic_elu() {
    for bad in [0.0, -0.5, f64::NAN, f64::INFINITY] {
        let c = B2buaConfig { overload_panic_elu_threshold: bad, ..Default::default() };
        let e = c.validate().expect_err("non-positive/NaN panic-ELU must be rejected");
        assert!(e.contains("B2BUA_OVERLOAD_PANIC_ELU_THRESHOLD"), "msg was: {e}");
    }
}

#[test]
fn allows_panic_elu_at_or_above_one_as_disable() {
    // `>= 1.0` is the documented way to disable the backstop (clamped ELU
    // never exceeds 1) — must NOT be rejected.
    for ok in [1.0, 1.5] {
        let c = B2buaConfig { overload_panic_elu_threshold: ok, ..Default::default() };
        assert!(c.validate().is_ok(), "{ok} should validate");
    }
}

#[test]
fn rejects_zero_cps_rate_when_gate_enabled() {
    let c = B2buaConfig { cps_bucket_size: 1000, cps_bucket_rate: 0, ..Default::default() };
    let e = c.validate().expect_err("zero refill with gate on must be rejected");
    assert!(e.contains("B2BUA_CPS_BUCKET_RATE"), "msg was: {e}");
}

#[test]
fn allows_zero_cps_rate_when_gate_disabled() {
    // size == 0 disables the hard CPS gate, so a 0 refill rate is moot.
    let c = B2buaConfig { cps_bucket_size: 0, cps_bucket_rate: 0, ..Default::default() };
    assert!(c.validate().is_ok());
}

#[test]
fn rejects_setup_deadline_at_or_above_the_txn_bound() {
    // 300 s >= 158 s: the txn layer would CANCEL the b-leg before the app
    // gives up (the ordering inversion) — refuse to start.
    let c = B2buaConfig {
        setup_timeout_ms: 300_000,
        invite_txn_timeout_sec: 158,
        ..Default::default()
    };
    let e = c.validate().expect_err("setup >= txn bound must be rejected");
    assert!(e.contains("B2BUA_SETUP_TIMEOUT_MS"), "msg was: {e}");
}

#[test]
fn a_keepalive_past_the_longest_delay_is_refused() {
    for (keepalive, reaper) in [(B2buaConfig::MAX_KEEPALIVE_SEC + 1, 0), (i64::MAX, 1_000)] {
        let c = B2buaConfig {
            keepalive_interval_sec: keepalive,
            reaper_idle_max_sec: reaper,
            ..Default::default()
        };
        let e = c.validate().expect_err("a cadence past the longest delay must be rejected");
        assert!(e.contains(&format!("B2BUA_KEEPALIVE_SEC={keepalive} > max 2147483 s")), "{e}");
    }
}

#[test]
fn a_keepalive_at_the_longest_delay_validates() {
    let c = B2buaConfig {
        keepalive_interval_sec: 2_147_483,
        limiter_refresh_sec: 86_400,
        ..Default::default()
    };
    assert_eq!(c.validate(), Ok(()));
}

#[test]
fn rejects_txn_bound_outside_the_supported_range() {
    for bad in [700, 20] {
        let c =
            B2buaConfig { invite_txn_timeout_sec: bad, setup_timeout_ms: 0, ..Default::default() };
        let e = c.validate().expect_err("out-of-range invite_txn_timeout_sec must be rejected");
        assert!(e.contains("B2BUA_INVITE_TXN_TIMEOUT_SEC"), "msg was: {e}");
    }
}

#[test]
fn first_response_bound_is_a_deadline_between_two_rungs_and_timer_b() {
    // Default: three re-sends, then the hop is given up.
    assert_eq!(B2buaConfig::default().invite_first_response_timeout_sec, 5);
    assert_eq!(B2buaConfig::default().invite_first_response_timeout_ms(), 5_000);
    // 1 s would send the INVITE effectively once; 33 s is above the RFC
    // value the class already gives up at.
    for bad in [1, 33, 0, -5] {
        let c = B2buaConfig { invite_first_response_timeout_sec: bad, ..Default::default() };
        let e = c
            .validate()
            .expect_err("out-of-range invite_first_response_timeout_sec must be rejected");
        assert!(e.contains("B2BUA_INVITE_FIRST_RESPONSE_TIMEOUT_SEC"), "msg was: {e}");
    }
    // The floor (two re-sends) and the ceiling (Timer B) are both allowed.
    for ok in [2, 5, 32] {
        let c = B2buaConfig { invite_first_response_timeout_sec: ok, ..Default::default() };
        assert!(c.validate().is_ok(), "{ok} s must be accepted");
        assert_eq!(c.invite_first_response_timeout_ms(), ok as u64 * 1000);
    }
    // A harness config that writes a non-positive value anyway arms the
    // default, never a degenerate bound.
    let c = B2buaConfig { invite_first_response_timeout_sec: 0, ..Default::default() };
    assert_eq!(c.invite_first_response_timeout_ms(), 5_000);
}

#[test]
fn allows_setup_deadline_strictly_below_a_raised_txn_bound() {
    let c = B2buaConfig {
        setup_timeout_ms: 300_000,
        invite_txn_timeout_sec: 400,
        ..Default::default()
    };
    assert!(c.validate().is_ok());
}

#[test]
fn disabled_setup_deadline_skips_the_ordering_check() {
    // <= 0 disables the app deadline; only the range check applies.
    let c = B2buaConfig { setup_timeout_ms: 0, invite_txn_timeout_sec: 158, ..Default::default() };
    assert!(c.validate().is_ok());
}

#[test]
fn clamps_no_answer_above_the_margin_ceiling() {
    let c = B2buaConfig { invite_txn_timeout_sec: 200, ..Default::default() };
    // Above `bound − margin` → held to the ceiling; at/under it → untouched.
    assert_eq!(c.clamp_no_answer_ms(250_000), 192_000);
    assert_eq!(c.clamp_no_answer_ms(200_000), 192_000);
    // Inside the margin band (192 < 195 < 200): equally clamped — a value
    // there would strand the CANCEL→487 exchange just the same.
    assert_eq!(c.clamp_no_answer_ms(195_000), 192_000);
    assert_eq!(c.clamp_no_answer_ms(192_000), 192_000);
    assert_eq!(c.clamp_no_answer_ms(191_000), 191_000);
    assert_eq!(c.clamp_no_answer_ms(30_000), 30_000);
}

#[test]
fn derived_reaper_idle_window_is_floored_above_the_txn_bound() {
    // 3 × keepalive (360 s) would undercut a 400 s ring: the derived window
    // must floor at bound + one keepalive interval.
    let c = B2buaConfig {
        invite_txn_timeout_sec: 400,
        keepalive_interval_sec: 120,
        reaper_idle_max_sec: 0,
        ..Default::default()
    };
    assert_eq!(c.reaper_idle_max_ms(), 520_000);
    // Default bound (158 s): the 3× derivation already clears it — unchanged.
    let d = B2buaConfig::default();
    assert_eq!(d.reaper_idle_max_ms(), 3 * d.keepalive_interval_sec * 1000);
}

/// An unvalidated configuration at the ends of `i64` derives its windows
/// saturated, never wrapped.
#[test]
fn derived_windows_saturate_at_the_ends_of_i64() {
    let high = B2buaConfig {
        invite_txn_timeout_sec: i64::MAX,
        keepalive_interval_sec: i64::MAX,
        reaper_idle_max_sec: 0,
        ..Default::default()
    };
    assert_eq!(high.reaper_idle_max_ms(), i64::MAX);
    let low = B2buaConfig { invite_txn_timeout_sec: i64::MIN, ..Default::default() };
    assert_eq!(low.clamp_no_answer_ms(0), i64::MIN, "the ceiling holds at the bottom");
}

#[test]
fn rejects_explicit_reaper_idle_window_at_or_under_the_txn_bound() {
    // keepalive 150 keeps the 2×-keepalive rule satisfied (400 ≥ 300), so
    // the txn-bound rule is what rejects the 400 s window against a 400 s
    // ring.
    let c = B2buaConfig {
        invite_txn_timeout_sec: 400,
        setup_timeout_ms: 300_000,
        keepalive_interval_sec: 150,
        reaper_idle_max_sec: 400,
        ..Default::default()
    };
    let e = c.validate().expect_err("an idle window a ringing call can outlive must be rejected");
    assert!(e.contains("B2BUA_INVITE_TXN_TIMEOUT_SEC"), "msg was: {e}");
    let ok = B2buaConfig { reaper_idle_max_sec: 401, ..c };
    assert!(ok.validate().is_ok());
}

#[test]
fn rejects_a_nonpositive_ack_deadline() {
    // RFC 3261 §13.3.1.4: the give-up is a deadline, not a switch — no
    // value may configure an un-ACKed 2xx that never ends the session.
    for bad in [0, -5] {
        let c = B2buaConfig { ack_timeout_sec: bad, ..Default::default() };
        let e = c.validate().expect_err("a non-positive ACK deadline must be rejected");
        assert!(e.contains("B2BUA_ACK_TIMEOUT_SEC"), "msg was: {e}");
    }
    assert!(B2buaConfig { ack_timeout_sec: 1, ..Default::default() }.validate().is_ok());
}

#[test]
fn nonpositive_ack_deadline_falls_back_to_the_default_ms() {
    // A harness config that writes 0 anyway arms the 32 s default, never a
    // ladder whose give-up tears nothing down.
    for bad in [0, -5] {
        let c = B2buaConfig { ack_timeout_sec: bad, ..Default::default() };
        assert_eq!(c.ack_timeout_ms(), 32_000);
    }
    assert_eq!(B2buaConfig { ack_timeout_sec: 6, ..Default::default() }.ack_timeout_ms(), 6_000);
}

#[test]
fn nonpositive_call_control_timeout_is_rejected() {
    for bad in [0, -1] {
        let c = B2buaConfig { call_control_timeout_ms: bad, ..Default::default() };
        let e = c.validate().expect_err("a non-positive setup budget must be rejected");
        assert!(e.contains("B2BUA_CALL_CONTROL_TIMEOUT_MS"), "msg was: {e}");
    }
    let shortest =
        B2buaConfig { call_control_timeout_ms: 2, call_start_bound_ms: 1, ..Default::default() };
    assert!(shortest.validate().is_ok());
}

#[test]
fn a_start_bound_not_inside_the_setup_budget_is_rejected() {
    assert_eq!(B2buaConfig::default().call_start_bound_ms, 4_000);
    for bad in [0, -1, 5_000, 6_000] {
        let c = B2buaConfig { call_start_bound_ms: bad, ..Default::default() };
        let e = c.validate().expect_err("a start bound outside the setup budget is rejected");
        assert!(e.contains("B2BUA_CALL_START_BOUND_MS"), "msg was: {e}");
    }
    let c = B2buaConfig { call_start_bound_ms: 4_999, ..Default::default() };
    assert!(c.validate().is_ok());
}

#[test]
fn nonpositive_call_control_timeout_reads_the_default() {
    for bad in [0, -1] {
        let c = B2buaConfig { call_control_timeout_ms: bad, ..Default::default() };
        assert_eq!(c.call_control_timeout(), std::time::Duration::from_millis(5_000));
    }
    let c = B2buaConfig { call_control_timeout_ms: 12_000, ..Default::default() };
    assert_eq!(c.call_control_timeout(), std::time::Duration::from_millis(12_000));
}

#[test]
fn nonpositive_txn_bound_falls_back_to_the_default_ms() {
    // 0 is NOT "disabled" for the transaction bound (validate refuses it at
    // boot); a harness config that writes it anyway gets the 158 s default,
    // never a degenerate near-zero bound.
    let c = B2buaConfig { invite_txn_timeout_sec: 0, ..Default::default() };
    assert_eq!(c.invite_txn_timeout_ms(), 158_000);
}

fn with_capacity(capacity: CapacityConfig) -> B2buaConfig {
    B2buaConfig { capacity, ..Default::default() }
}

#[test]
fn capacity_ceilings_are_off_by_default_and_validate() {
    assert_eq!(B2buaConfig::default().capacity, CapacityConfig::default());
    let ok = CapacityConfig {
        calls: Ceilings { normal: Some(10), emergency: Some(12) },
        transactions: Ceilings { normal: Some(100), emergency: None },
        rss_bytes: Ceilings { normal: None, emergency: Some(1 << 30) },
    };
    assert_eq!(with_capacity(ok).validate(), Ok(()));
}

#[test]
fn an_emergency_ceiling_below_the_normal_one_is_refused() {
    let c = with_capacity(CapacityConfig {
        calls: Ceilings { normal: Some(10), emergency: Some(9) },
        ..Default::default()
    });
    let err = c.validate().unwrap_err();
    assert!(err.contains("B2BUA_MAX_CALLS_EMERGENCY"), "{err}");
}

#[test]
fn an_events_limit_of_zero_or_under_the_messages_limit_is_refused() {
    let limits = |messages, events| {
        let (max_messages_per_call, max_events_per_call) = (messages, events);
        B2buaConfig { max_messages_per_call, max_events_per_call, ..Default::default() }.validate()
    };
    assert!(limits(300, 300).is_ok(), "the messages limit is the floor");
    for (messages, events) in [(300, 299), (0, 0)] {
        let err = limits(messages, events).unwrap_err();
        assert!(err.contains(&format!("B2BUA_MAX_EVENTS_PER_CALL={events}")), "{err}");
    }
}

/// The limiter refreshes of a quiet call may take half of the events limit
/// over one keepalive interval, never more.
#[test]
fn a_keepalive_interval_whose_refreshes_take_over_half_the_events_limit_is_refused() {
    let set = |keepalive_interval_sec, limiter_refresh_sec, max_events_per_call| {
        let c = B2buaConfig {
            keepalive_interval_sec,
            limiter_refresh_sec,
            max_events_per_call,
            ..Default::default()
        };
        c.validate()
    };
    assert_eq!(set(20_000, 40, 1_000), Ok(()), "500 refreshes, half of 1000");
    let err = set(20_001, 40, 1_000).expect_err("over half");
    for named in [
        "B2BUA_KEEPALIVE_SEC=20001",
        "LIMITER_REFRESH_SECONDS=40",
        "B2BUA_MAX_EVENTS_PER_CALL=1000",
    ] {
        assert!(err.contains(named), "{named} in {err}");
    }
    assert_eq!(set(20_001, 41, 1_000), Ok(()), "a longer refresh period");
    assert_eq!(set(20_001, 40, 1_001), Ok(()), "a higher limit");
}

#[test]
fn a_lifetime_message_cap_of_zero_is_refused() {
    let c = B2buaConfig { max_messages_per_call_lifetime: 0, ..Default::default() };
    let err = c.validate().unwrap_err();
    assert!(err.contains("B2BUA_MAX_MESSAGES_PER_CALL_LIFETIME"), "{err}");
}

#[test]
fn a_call_id_message_budget_of_zero_is_refused() {
    let c = B2buaConfig { max_messages_per_call_id: 0, ..Default::default() };
    let err = c.validate().unwrap_err();
    assert!(err.contains("B2BUA_CAP_MESSAGES_PER_CALL_ID=0"), "{err}");
}

#[test]
fn a_call_id_message_budget_under_100_lifetime_caps_is_refused() {
    let at_floor = B2buaConfig {
        max_messages_per_call_lifetime: 1_000,
        max_messages_per_call_id: 100_000,
        ..Default::default()
    };
    assert!(at_floor.validate().is_ok(), "100 lifetime caps is the floor");
    let under = B2buaConfig { max_messages_per_call_id: 99_999, ..at_floor };
    let err = under.validate().unwrap_err();
    assert!(err.contains("B2BUA_CAP_MESSAGES_PER_CALL_ID=99999"), "{err}");
}

#[test]
fn a_zero_ceiling_is_refused() {
    let capacity = CapacityConfig {
        rss_bytes: Ceilings { normal: Some(0), emergency: None },
        ..Default::default()
    };
    assert!(with_capacity(capacity).validate().is_err(), "{capacity:?}");
}

#[test]
fn a_class_meets_its_own_ceiling() {
    let both = Ceilings { normal: Some(10), emergency: Some(12) };
    assert_eq!(both.for_class(false), Some(10));
    assert_eq!(both.for_class(true), Some(12));
    let hard_only = Ceilings { normal: None, emergency: Some(12) };
    assert_eq!(hard_only.for_class(false), Some(12), "the hard ceiling bounds everyone");
    let soft_only = Ceilings { normal: Some(10), emergency: None };
    assert_eq!(soft_only.for_class(true), None);
}

#[test]
fn a_retry_after_range_picks_inside_its_bounds() {
    let range = RetryAfterRange { min_sec: 0, max_sec: 10 };
    assert_eq!(range.pick(0), 0);
    assert_eq!(range.pick(10), 10);
    assert_eq!(range.pick(11), 0, "the roll wraps over the 11 values");
    for roll in [1u64, 7, 12_345, u64::MAX] {
        assert!((0..=10).contains(&range.pick(roll)), "roll={roll}");
    }
    assert_eq!(RetryAfterRange { min_sec: 2, max_sec: 2 }.pick(u64::MAX), 2);
    let widest = RetryAfterRange { min_sec: 0, max_sec: u32::MAX };
    assert_eq!(widest.pick(u64::from(u32::MAX)), u32::MAX, "no overflow at the widest");
}

#[test]
fn an_empty_glare_retry_after_range_is_refused() {
    let c = B2buaConfig {
        glare_retry_after: Some(RetryAfterRange { min_sec: 5, max_sec: 4 }),
        ..B2buaConfig::default()
    };
    let err = c.validate().expect_err("an empty range");
    assert!(err.contains("glare_retry_after"), "{err}");
    let c = B2buaConfig {
        glare_retry_after: Some(RetryAfterRange { min_sec: 0, max_sec: 10 }),
        ..B2buaConfig::default()
    };
    assert!(c.validate().is_ok(), "{:?}", c.validate());
}

/// A config built in code meets the event-queue gate's relations at boot:
/// every bound positive, each accept bound below its refusal bound, the
/// refusal depth within the queue, the interval below the hold.
#[test]
fn the_event_queue_gate_relations_are_checked() {
    let with =
        |gate: EventQueueGateConfig| B2buaConfig { event_queue_gate: gate, ..Default::default() };
    let d = EventQueueGateConfig::default();
    assert_eq!(d.validate(), Ok(()));
    let refused = [
        EventQueueGateConfig { refuse_interval_ms: 0, ..d },
        EventQueueGateConfig { accept_depth: d.refuse_depth, ..d },
        EventQueueGateConfig { accept_delay_ms: d.refuse_delay_ms, ..d },
        EventQueueGateConfig { refuse_interval_ms: d.accept_hold_ms, ..d },
        EventQueueGateConfig { refuse_depth: EVENT_QUEUE_CAPACITY + 1, ..d },
        EventQueueGateConfig { connection_depth: Some(0), ..d },
        EventQueueGateConfig { connection_depth: Some(d.refuse_depth), ..d },
        EventQueueGateConfig { connection_refuse_depth: Some(d.connection_depth()), ..d },
    ];
    for gate in refused {
        let err = with(gate).validate().unwrap_err();
        assert!(err.starts_with("B2BUA_EVENT_QUEUE_"), "{gate:?}: {err}");
    }
    assert_eq!(
        EventQueueGateConfig { refuse_interval_ms: d.accept_hold_ms, ..d }.validate(),
        Err(GateViolation::NotBelow {
            low: GateBound::RefuseInterval,
            high: GateBound::AcceptHold,
            why: "a refusal would end before a delay that persists could trip it again",
        })
    );
    let at_the_bound = EventQueueGateConfig { refuse_depth: EVENT_QUEUE_CAPACITY, ..d };
    assert_eq!(with(at_the_bound).validate(), Ok(()), "the queue's bound is reachable");
}

/// The transaction layer resolves no name, so an outbound proxy it sends to
/// must be an IP literal; a worker standing alone states none.
#[test]
fn an_outbound_proxy_is_an_ip_literal() {
    let named =
        B2buaConfig { front: Front::single_face("proxy.example", 5060), ..Default::default() };
    let err = named.validate().expect_err("a named outbound proxy is refused");
    assert!(err.contains("B2BUA_OUTBOUND_PROXY=proxy.example:5060"), "{err}");
    let literal =
        B2buaConfig { front: Front::single_face("192.0.2.9", 5060), ..Default::default() };
    assert_eq!(literal.validate(), Ok(()));
}
