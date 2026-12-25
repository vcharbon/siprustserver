use super::*;
use crate::runner_env::{cdr_ring_from_lookup, switch};
use b2bua::config::{CaptureLimits, CdrConfig};

fn suffixes(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn ip_literal_dest_is_admissible_regardless_of_suffixes() {
    // The default B2BUA_DEST (127.0.0.1) and any IP literal must boot even
    // with an empty allow-list.
    assert!(validate_default_dest("127.0.0.1", &suffixes(&[])).is_ok());
}

#[test]
fn dest_matching_a_configured_suffix_boots() {
    assert!(validate_default_dest(
        "sipp-uas.sip-test.svc.cluster.local",
        &suffixes(&[".svc.cluster.local"])
    )
    .is_ok());
}

#[test]
fn dest_excluded_by_its_own_allow_list_refuses_boot() {
    let e = validate_default_dest("bob", &suffixes(&[".svc.cluster.local"]))
        .expect_err("a default callee its own allow-list rejects must fail boot");
    assert!(e.contains("B2BUA_DEST"), "msg was: {e}");
}

#[test]
fn star_wildcard_admits_any_dest() {
    assert!(validate_default_dest("bob", &suffixes(&["*"])).is_ok());
}

#[test]
fn ingress_brake_pct_out_of_range_refuses_boot() {
    assert!(validate_ingress_brake_pct(0).is_err());
    assert!(validate_ingress_brake_pct(101).is_err());
    // boundaries are in range
    assert!(validate_ingress_brake_pct(1).is_ok());
    assert!(validate_ingress_brake_pct(100).is_ok());
}

fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let pairs: Vec<(String, String)> =
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |key| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

/// The privacy-service switch is on unless stated off; a value that is
/// neither on nor off refuses the boot rather than picking a side.
#[test]
fn the_privacy_service_switch_defaults_on_and_reads_off() {
    let read = |v: Option<&str>| switch("B2BUA_PRIVACY_SERVICE", v.map(String::from), true);
    assert_eq!(read(None), Ok(true));
    assert_eq!(read(Some(" ")), Ok(true));
    assert_eq!(read(Some("on")), Ok(true));
    assert_eq!(read(Some("off")), Ok(false));
    assert_eq!(read(Some("0")), Ok(false));
    assert_eq!(read(Some("FALSE")), Ok(false));
    let refused = read(Some("of")).expect_err("neither on nor off");
    assert!(refused.contains("B2BUA_PRIVACY_SERVICE"), "{refused}");
}

#[test]
fn a_blank_value_states_nothing() {
    assert_eq!(stated(None), None);
    assert_eq!(stated(Some(String::new())), None);
    assert_eq!(stated(Some("  ".into())), None);
    assert_eq!(stated(Some(" 8 ".into())), Some("8".into()));
    assert_eq!(stated_list(Some(" , ".into())), None);
    assert_eq!(stated_list(Some("Allow, ".into())), Some(vec!["Allow".to_string()]));
}

fn ring(cap: usize, captured: &[&str], finals: Option<&[&str]>) -> CdrConfig {
    let names = |l: &[&str]| l.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    CdrConfig {
        message_ring: cap,
        captured_headers: names(captured),
        final_response_headers: finals.map(names),
        ..Default::default()
    }
}

#[test]
fn the_ring_knobs_read_blank_as_unset() {
    assert_eq!(cdr_ring_from_lookup(lookup(&[])), Ok(ring(0, &[], None)));
    assert_eq!(
        cdr_ring_from_lookup(lookup(&[
            ("B2BUA_CDR_MESSAGE_RING", ""),
            ("B2BUA_CDR_CAPTURED_HEADERS", " , "),
            ("B2BUA_CDR_FINAL_RESPONSE_HEADERS", " ")
        ])),
        Ok(ring(0, &[], None))
    );
    assert_eq!(
        cdr_ring_from_lookup(lookup(&[
            ("B2BUA_CDR_MESSAGE_RING", " 16 "),
            ("B2BUA_CDR_CAPTURED_HEADERS", "Allow, Accept"),
            ("B2BUA_CDR_FINAL_RESPONSE_HEADERS", "Allow, User-Agent")
        ])),
        Ok(ring(16, &["Allow", "Accept"], Some(&["Allow", "User-Agent"])))
    );
}

/// The two bounds on what an entry keeps are read each on its own.
#[test]
fn the_capture_bounds_are_read_from_their_own_knobs() {
    let read = |vars: &[(&str, &str)]| {
        cdr_ring_from_lookup(lookup(vars)).expect("parsable").capture_limits
    };
    let unset = CaptureLimits::default();
    assert_eq!(
        read(&[("B2BUA_CDR_HEADER_VALUE_BYTES", "100")]),
        CaptureLimits { value_bytes: 100, ..unset }
    );
    assert_eq!(
        read(&[("B2BUA_CDR_HEADER_ENTRY_BYTES", "9000"), ("B2BUA_CDR_HEADER_VALUE_BYTES", "")]),
        CaptureLimits { entry_bytes: 9_000, ..unset }
    );
}

/// An unparsable knob is a boot refusal returned to the runner, naming the
/// variable, never a panic.
#[test]
fn an_unparsable_ring_count_is_a_boot_refusal_naming_it() {
    for key in
        ["B2BUA_CDR_MESSAGE_RING", "B2BUA_CDR_HEADER_VALUE_BYTES", "B2BUA_CDR_HEADER_ENTRY_BYTES"]
    {
        let refused = cdr_ring_from_lookup(lookup(&[(key, "lots")]))
            .expect_err("an unparsable count refuses the boot");
        assert!(refused.contains(key), "{refused}");
    }
}

/// The CDR buffer's depth reads up to its ceiling; one above it, or past
/// what the platform counts, is a boot refusal naming the variable.
#[test]
fn a_cdr_queue_depth_above_the_ceiling_is_a_boot_refusal_naming_it() {
    use crate::runner_env::cdr_queue_from_lookup;
    let max = b2bua::cdr::BufferedCdrWriter::MAX_QUEUE;
    let depth = |v: &str| cdr_queue_from_lookup(lookup(&[("B2BUA_CDR_QUEUE", v)]));
    assert_eq!(cdr_queue_from_lookup(lookup(&[])), Ok(1_024));
    assert_eq!(depth("0"), Ok(0));
    assert_eq!(depth(&max.to_string()), Ok(max));
    for refused in [(max + 1).to_string(), usize::MAX.to_string(), format!("{}0", usize::MAX)] {
        let e = depth(&refused).expect_err("a depth above the ceiling refuses the boot");
        assert!(e.contains("B2BUA_CDR_QUEUE"), "{refused}: {e}");
    }
}

#[test]
fn split_host_port_defaults_and_parses() {
    assert_eq!(split_host_port("bob:5071"), ("bob".to_string(), 5071));
    assert_eq!(split_host_port("bob"), ("bob".to_string(), 5060));
    assert_eq!(split_host_port("bob:nope"), ("bob".to_string(), 5060));
}

/// The probe server's address takes the pod's IPv6 address as a
/// `$(POD_IP):9091` value expands it, with no brackets.
#[test]
fn a_listen_address_reads_an_ipv6_address_without_brackets() {
    assert_eq!(crate::resolve("fd00::5:9091").unwrap(), "[fd00::5]:9091".parse().unwrap());
    assert_eq!(crate::resolve("10.0.0.5:9091").unwrap(), "10.0.0.5:9091".parse().unwrap());
}

#[test]
fn the_admin_address_defaults_to_loopback_and_refuses_any_other() {
    assert_eq!(
        crate::runner_env::admin_addr(lookup(&[])).unwrap(),
        "127.0.0.1:9094".parse().unwrap()
    );
    for v6 in ["[::1]:19094", "::1:19094"] {
        let stated = lookup(&[("B2BUA_ADMIN", v6)]);
        assert_eq!(crate::runner_env::admin_addr(stated).unwrap(), "[::1]:19094".parse().unwrap());
    }
    for refused in ["0.0.0.0:9094", "10.0.0.5:9094", "fd00::5:9094", "localhost:9094"] {
        let e = crate::runner_env::admin_addr(lookup(&[("B2BUA_ADMIN", refused)])).unwrap_err();
        assert!(e.contains("B2BUA_ADMIN"), "{refused}: {e}");
    }
}

#[test]
fn a_worker_states_no_exemption_unless_the_variable_names_one() {
    let limits = crate::runner_env::parser_limits(|_| None).expect("unset states nothing");
    assert_eq!(limits, sip_message::SipParserLimits::DEFAULT);
}

/// A blank value or a name no exemption has refuses the boot, naming the
/// variable, as on the proxy.
#[test]
fn an_exemption_variable_naming_nothing_known_refuses_the_boot() {
    for stated in ["", " , ", "not-an-exemption"] {
        let lookup = |key: &str| (key == "SIP_EXEMPTIONS").then(|| stated.to_string());
        let refused = crate::runner_env::parser_limits(lookup).expect_err("refused");
        assert!(refused.contains("SIP_EXEMPTIONS"), "{stated:?}: {refused}");
    }
}
