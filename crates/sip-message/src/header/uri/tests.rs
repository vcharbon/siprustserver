use super::*;

fn uri(s: &str) -> Uri {
    Uri::parse(&SipStr::owned(s)).unwrap_or_else(|e| panic!("{s}: {}", e.reason))
}

#[test]
fn a_full_uri_reads_every_part() {
    let u = uri("sips:alice@atlanta.com:5061;transport=tls;lr?Replaces=abc");
    assert_eq!(u.scheme(), "sips");
    assert!(u.is_secure());
    assert_eq!(u.user(), Some("alice"));
    assert_eq!(u.host_port(), ("atlanta.com", 5061));
    assert_eq!(u.param("transport").and_then(ParamValue::as_str), Some("tls"));
    assert!(u.is_loose_route());
    assert_eq!(u.escaped_header("replaces").as_deref(), Some("abc"));
}

// A URI headed for a Request-URI sheds its `?headers` list (RFC 3261
// §19.1.1) and keeps everything a Request-URI may carry.
#[test]
fn dropping_escaped_headers_keeps_the_rest_of_the_uri() {
    let bare = uri("sip:carol@chicago.com:5062;transport=tcp?Replaces=abc%3Bto-tag%3Dx")
        .without_escaped_headers();
    assert_eq!(bare.to_string(), "sip:carol@chicago.com:5062;transport=tcp");
    assert_eq!(bare.escaped_header("Replaces"), None);
}

#[test]
fn a_portless_uri_reports_the_default() {
    assert_eq!(uri("sip:bob@biloxi.com").host_port(), ("biloxi.com", 5060));
    assert_eq!(uri("sip:bob@biloxi.com").port(), None);
}

#[test]
fn an_ipv6_literal_loses_and_regains_its_brackets() {
    let u = uri("sip:[2001:db8::1]:5080");
    assert_eq!(u.host(), "2001:db8::1");
    assert_eq!(u.port(), Some(5080));
    assert_eq!(u.to_string(), "sip:[2001:db8::1]:5080");
    let with_user = uri("sip:bob@[2001:db8::1]:5060;transport=tcp");
    assert_eq!(with_user.host_port(), ("2001:db8::1", 5060));
    let text = "sip:bob@[2001:db8::1]:5060;transport=tcp";
    assert_eq!(with_user.normalized().to_string(), text);
    assert_eq!(uri("sip:[2001:db8::1]").host_port(), ("2001:db8::1", 5060));
}

// RFC 3261 §19.1.1 requires the brackets, so the value is malformed —
// refusing it keeps a router from resolving `2001`.
#[test]
fn an_unbracketed_ipv6_host_is_refused_not_truncated() {
    for text in ["sip:2001:db8::1", "sip:alice@2001:db8::1", "sip:2001:db8::1;transport=udp"] {
        assert!(Uri::parse(&SipStr::owned(text)).is_err(), "{text} was accepted");
        let opaque = Uri::parse_or_verbatim(&SipStr::owned(text));
        assert!(opaque.is_opaque());
        assert_eq!(opaque.to_string(), text);
    }
    // One colon is a port, not a truncation.
    assert_eq!(uri("sip:h:5061").host_port(), ("h", 5061));
}

#[test]
fn an_out_of_range_port_is_rejected() {
    assert!(Uri::parse(&SipStr::owned("sip:h:88161")).is_err());
}

#[test]
fn a_schemeless_value_is_opaque_not_a_uri() {
    assert!(Uri::parse(&SipStr::owned("*")).is_err());
    assert_eq!(Uri::parse_or_verbatim(&SipStr::owned("*")).to_string(), "*");
}

/// A port colon is not a scheme colon: a composer that reads one as the
/// other emits a name-addr holding no URI at all.
#[test]
fn a_port_colon_does_not_make_a_value_scheme_bearing() {
    assert!(Uri::value_has_scheme("sip:anonymous@host"));
    assert!(Uri::value_has_scheme("SIPS:bob@biloxi.com"));
    assert!(Uri::value_has_scheme("tel:+15550900002"));
    assert!(Uri::value_has_scheme("urn:service:sos"));
    assert!(!Uri::value_has_scheme("anonymous@198.51.100.20:5060"));
    assert!(!Uri::value_has_scheme("172.31.16.99"));
    assert!(!Uri::value_has_scheme("680181015550900002"));
    assert!(!Uri::value_has_scheme(""));
    assert!(!Uri::value_has_scheme(":5060"));
}

#[test]
fn an_unedited_uri_renders_the_bytes_it_was_read_from() {
    // Including the parts the field renderer would normalize away: the
    // scheme case and the case of a parameter name.
    let text = "SIP:Bob@biloxi.com:5060;Transport=TCP?Subject=hi&Replaces=abc";
    assert_eq!(uri(text).to_string(), text);
    assert_eq!(uri(text).scheme(), "sip");
}

/// `header = hname "=" hvalue` (RFC 3261 §25.1): a sip pair without its `=`
/// refuses the URI; a tel URI keeps the pair valueless and renders it back
/// without one.
#[test]
fn an_escaped_header_with_no_value_is_sip_malformed_and_kept_in_tel() {
    assert!(Uri::parse(&SipStr::owned("sip:a@h?X-Trace")).is_err());
    assert!(Uri::parse(&SipStr::owned("sip:a@h?a=b&X-Trace&c=d")).is_err());
    assert_eq!(uri("sip:a@h?X-Trace=").normalized().to_string(), "sip:a@h?X-Trace=");

    let mixed = uri("tel:+15550100?a=b&X-Trace&c=d").normalized();
    assert_eq!(mixed.to_string(), "tel:+15550100?a=b&X-Trace&c=d");
    assert_eq!(
        mixed.escaped_headers().collect::<Vec<_>>(),
        vec![("a", Some("b")), ("X-Trace", None), ("c", Some("d"))],
    );
    assert_eq!(mixed.escaped_header("X-Trace"), None);
}

#[test]
fn an_edited_uri_renders_from_its_parts() {
    let edited = uri("SIP:bob@biloxi.com").with_port(5070);
    assert_eq!(edited.to_string(), "sip:bob@biloxi.com:5070");
    assert_eq!(uri("SIP:bob@biloxi.com").normalized().to_string(), "sip:bob@biloxi.com");
}

#[test]
fn spelling_is_not_identity() {
    assert_eq!(uri("SIP:bob@biloxi.com"), uri("sip:bob@biloxi.com"));
    assert_eq!(uri("sip:bob@biloxi.com"), Uri::sip_user("bob", "biloxi.com"));
}

#[test]
fn text_borrows_the_source_and_renders_an_edited_uri() {
    let text = "SIP:Bob@biloxi.com;Transport=TCP";
    assert!(matches!(uri(text).text(), Cow::Borrowed(t) if t == text));
    assert_eq!(uri(text).with_port(5070).text(), "sip:Bob@biloxi.com:5070;Transport=TCP");
}

/// A tel URI's subscriber is its number as written, parameters dropped (RFC
/// 3966 §3); a sip URI has none.
#[test]
fn a_tel_uri_names_its_subscriber_as_written() {
    let tel = uri("tel:+1-555-0100;isub=12;phone-context=+1");
    assert_eq!(tel.tel_subscriber(), Some("+1-555-0100"));
    assert_eq!(uri("TEL:5550100").tel_subscriber(), Some("5550100"));
    assert_eq!(uri("sip:5550100@example.com").tel_subscriber(), None);
}

// Same subscriber, every URI byte different: scheme, host, port, params and
// RFC 3966 visual separators all drop out of the identity.
#[test]
fn user_identity_is_scheme_host_and_separator_insensitive() {
    assert!(uri("tel:+1-408-555-1212").same_user_identity(&uri("sip:+14085551212@gw.com")));
    assert!(uri("TEL:+1555").same_user_identity(&uri("tel:+1555")));
    assert_eq!(uri("tel:(408)555.1212").user_identity().as_deref(), Some("4085551212"));
    assert_eq!(
        uri("sip:+15550900012;verstat=TN-Validation-Passed@foo.example.com:5060;user=phone")
            .user_identity()
            .as_deref(),
        Some("+15550900012"),
    );
}

// The password is no part of the user (RFC 3261 §19.1.1): it neither tells
// two identities apart nor shows in one, and its digits are not dialled.
#[test]
fn user_identity_leaves_the_password_out() {
    assert_eq!(uri("sip:alice:pw@example.com").user_identity().as_deref(), Some("alice"));
    assert!(uri("sip:alice:pw@example.com").same_user_identity(&uri("sip:alice@example.com")));
    let phone = uri("sip:+1-555-0100;npdi:42@example.com");
    assert_eq!(phone.user_identity().as_deref(), Some("+15550100"));
    assert_eq!(phone.user_digits().as_deref(), Some("15550100"));
}

// A non-phone user is compared byte-exact (RFC 3261 §19.1.4), and a URI
// naming no user names no identity — so two userless URIs never match.
#[test]
fn user_identity_is_case_sensitive_and_absent_without_a_user() {
    assert_eq!(uri("sip:a.smith@example.com").user_identity().as_deref(), Some("a.smith"));
    assert!(!uri("sip:Alice@a.example").same_user_identity(&uri("sip:alice@b.example")));
    assert_eq!(uri("sip:10.0.0.1:5060").user_identity(), None);
    assert!(!uri("sip:host-only.example").same_user_identity(&uri("sip:host-only.example")));
}

// The dial form of one subscriber, however the peer spelled it, reduces to
// one digit string; a user-parameter never leaks into it.
#[test]
fn user_digits_drop_punctuation_and_one_leading_trunk_prefix() {
    assert_eq!(uri("tel:+1-555-0123").user_digits().as_deref(), Some("15550123"));
    assert_eq!(uri("sip:0015550123@h").user_digits().as_deref(), Some("15550123"));
    assert_eq!(uri("sip:015550123@h").user_digits().as_deref(), Some("15550123"));
    assert_eq!(uri("sip:15550123@h;npdi").user_digits().as_deref(), Some("15550123"));
    assert_eq!(
        uri("sip:+15550900012;verstat=TN-Validation-Passed@foo.example.com")
            .user_digits()
            .as_deref(),
        Some("15550900012"),
    );
    // Exactly ONE prefix goes: a number that really starts 0 keeps the rest.
    assert_eq!(uri("sip:0009001@h").user_digits().as_deref(), Some("09001"));
}

#[test]
fn user_digits_are_absent_where_the_identity_has_no_digit() {
    assert_eq!(uri("sip:anonymous@anonymous.invalid").user_digits(), None);
    assert_eq!(uri("sip:10.0.0.1:5060").user_digits(), None);
}

#[test]
fn functional_updates_compose() {
    let u = Uri::sip_user("bob", "biloxi.com").with_port(5070).with_flag("lr");
    assert_eq!(u.to_string(), "sip:bob@biloxi.com:5070;lr");
    assert_eq!(u.without_param("lr").without_user().to_string(), "sip:biloxi.com:5070");
}

// RFC 3261 §25.1: `user-unreserved` admits `;` and `=` in the user part, and
// escapes stand for any byte. The user part ends at the `@`, so the host, the
// port and the URI parameters are the ones after it, and the URI renders back
// as written, normalized or rehomed.
#[test]
fn a_user_part_holding_semicolons_and_escapes_ends_at_the_at_sign() {
    let u = uri("sip:+33612345678;foo=bar@192.0.2.10:5070");
    assert_eq!(u.user(), Some("+33612345678;foo=bar"));
    assert_eq!(u.host_port(), ("192.0.2.10", 5070));
    assert!(u.params().is_empty());
    assert_eq!(u.to_string(), "sip:+33612345678;foo=bar@192.0.2.10:5070");
    assert_eq!(u.clone().normalized().to_string(), "sip:+33612345678;foo=bar@192.0.2.10:5070");

    let escaped = uri("sip:alice%3Bx=y;isub=12@192.0.2.10:5070;transport=udp?Subject=hi");
    assert_eq!(escaped.host_port(), ("192.0.2.10", 5070));
    assert_eq!(escaped.param("transport").and_then(ParamValue::as_str), Some("udp"));
    assert!(!escaped.params().has("isub"), "a user-part parameter is no URI parameter");
    assert_eq!(
        escaped.without_escaped_headers().to_string(),
        "sip:alice%3Bx=y;isub=12@192.0.2.10:5070;transport=udp"
    );
    assert_eq!(
        u.with_authority(HostPort::new("198.51.100.1", Some(5080))).to_string(),
        "sip:+33612345678;foo=bar@198.51.100.1:5080"
    );
}

/// RFC 3263 §4: `TARGET = maddr, else host`, with the URI's own port or the
/// default; RFC 3261 §19.1.1: the port applies to the `maddr`.
#[test]
fn the_next_hop_is_the_maddr_at_the_uris_own_port() {
    for (text, hop) in [
        ("sip:bob@name.example", ("name.example", 5060)),
        ("sip:bob@name.example:5070", ("name.example", 5070)),
        ("sip:bob@name.example;maddr=192.0.2.9", ("192.0.2.9", 5060)),
        ("sip:bob@name.example:5070;maddr=192.0.2.9", ("192.0.2.9", 5070)),
        ("sip:bob@name.example;MADDR=other.example;lr", ("other.example", 5060)),
        ("sip:bob@name.example;maddr=[2001:db8::9]", ("2001:db8::9", 5060)),
        ("sips:bob@name.example:5061;maddr=192.0.2.9", ("192.0.2.9", 5061)),
    ] {
        assert_eq!(uri(text).next_hop(), hop, "{text}");
    }
    assert_eq!(
        uri("sip:bob@name.example;maddr=192.0.2.9").host_port(),
        ("name.example", 5060),
        "`host_port` stays the authority"
    );
}

/// A tel URI's parameters name no address, and an opaque value has none.
#[test]
fn only_a_sip_uri_has_a_maddr_target() {
    assert_eq!(uri("tel:+15551212;maddr=192.0.2.9").maddr(), None);
    assert_eq!(Uri::opaque("not a uri;maddr=192.0.2.9").maddr(), None);
}

/// A target-role read refuses a `maddr` that names no host, so `next_hop` never
/// fails; a URI that names a party is never routed on.
#[test]
fn a_maddr_that_names_no_host_refuses_a_target_uri() {
    for bad in [
        "sip:bob@h.example;maddr",
        "sip:bob@h.example;maddr=1.2.3.4:5060",
        "sip:bob@h.example;maddr=1.2.3.999",
        "sip:bob@h.example;maddr=[[2001:db8::9]]",
        "sip:bob@h.example;maddr=[foo.example]",
        "sip:bob@h.example;maddr=[1.2.3.4]",
        "sip:bob@h.example;maddr=2001:db8::9",
        "sip:bob@h.example;maddr=[2001:db8::9",
        "sip:bob@h.example;maddr=a%20b",
        "sip:bob@h.example;MADDR",
    ] {
        assert!(Uri::parse(&SipStr::owned(bad)).is_err(), "{bad}");
        assert!(Uri::parse_as(&SipStr::owned(bad), UriRole::Identity).is_ok(), "{bad}");
    }
}

/// A repeat is the one reader's to refuse; until then the first is the one read,
/// and past its own `maddr` a URI holds none.
#[test]
fn a_maddr_written_twice_reads_once_and_two_maddrs_are_refused() {
    let repeated = uri("sip:bob@h.example;maddr=192.0.2.9;maddr=192.0.2.9");
    assert_eq!(repeated.next_hop(), ("192.0.2.9", 5060));
    assert_eq!(repeated.without_own_maddr().to_string(), "sip:bob@h.example");
    assert!(
        Uri::parse(&SipStr::owned("sip:bob@h.example;maddr=192.0.2.9;maddr=192.0.2.8")).is_err()
    );
}

/// RFC 3261 §19.1.1: a parameter written twice with one value reads as one
/// copy, renders with one, and keeps every other byte as written.
#[test]
fn a_parameter_written_twice_renders_once() {
    let read = uri("SIP:Bob@H.example;X-Dup=1;lr;x-dup=1;%41");
    assert_eq!(read.to_string(), "SIP:Bob@H.example;X-Dup=1;lr;%41");
    assert_eq!(read.repeated_params().collect::<Vec<_>>(), ["x-dup"]);
    assert_eq!(uri("sip:a@h;lr").repeated_params().count(), 0);
}

/// RFC 3261 §19.1.4 compares a parameter's name with an escape of an
/// unreserved character read as that character: a name written twice in
/// two such spellings is one parameter written twice.
#[test]
fn a_parameter_written_twice_in_two_spellings_is_one_parameter() {
    let read = uri("sip:a@h;lr;L%72;%75ser=phone");
    assert_eq!(read.to_string(), "sip:a@h;lr;%75ser=phone");
    assert_eq!(read.params().iter().count(), 2);
    assert!(Uri::parse(&SipStr::owned("sip:a@h;user=phone;%75SER=ip")).is_err());
}

/// An escape of a bracket is the bracket (§19.1.4: outside `reserved`), and
/// an escape of a `reserved` byte is another name: a repeat is told by
/// `same_uri_param`, in a short list and in one long enough to be indexed by
/// hashing, collapsed where the values agree and refused where they differ.
#[test]
fn a_repeat_is_told_by_the_one_name_comparison_in_a_short_and_a_long_list() {
    let padding: String = (0..20).map(|at| format!(";p{at}=0")).collect();
    for pad in ["", padding.as_str()] {
        let collapsed = uri(&format!("sip:a@h{pad};x[a=1;X%5ba=1;y=%5B1%5d;y=[1]"));
        assert_eq!(collapsed.params().iter().count(), 2 + pad.matches(';').count(), "{pad}");
        assert_eq!(collapsed.repeated_params().collect::<Vec<_>>(), ["X%5ba", "y"], "{pad}");
        let refused = format!("sip:a@h{pad};x[a=1;x%5Ba=2");
        assert!(Uri::parse(&SipStr::owned(&refused)).is_err(), "{refused}");
        let apart = uri(&format!("sip:a@h{pad};x/a=1;x%2Fa=2;a+b=1;a%2bb=2"));
        assert_eq!(apart.params().iter().count(), 4 + pad.matches(';').count(), "{pad}");
    }
}

/// The parameter accessors and writers find a parameter by its name as
/// `same_uri_param` tells it, written in any of its spellings.
#[test]
fn a_parameter_is_found_written_and_removed_in_any_spelling_of_its_name() {
    let read = uri("sip:a@h;%75SER=phone;%6Cr;x%5Ba=1;x%2Fa=2");
    assert_eq!(read.param("user").and_then(ParamValue::as_str), Some("phone"));
    assert_eq!(read.param("x[a").and_then(ParamValue::as_str), Some("1"));
    assert_eq!(read.param("x/a"), None);
    assert!(read.is_loose_route());
    let written = read.clone().with_param_value("user", "ip").expect("a value");
    assert_eq!(written.to_string(), "sip:a@h;%75SER=ip;%6Cr;x%5Ba=1;x%2Fa=2");
    let removed = read.without_param("X[A").without_param("lr");
    assert_eq!(removed.to_string(), "sip:a@h;%75SER=phone;x%2Fa=2");
    for (held, name, same) in [
        ("x%5Ba%5D", "x[a]", true),
        ("%74RANSPORT", "transport", true),
        ("x%2fa", "x%2Fa", true),
        ("x%2Fa", "x/a", false),
        ("a%2Bb", "a+b", false),
        ("a%3Ab", "a:b", false),
    ] {
        assert_eq!(Uri::same_uri_param(held, name), same, "{held} {name}");
        assert_eq!(Uri::uri_param_name(held) == Uri::uri_param_name(name), same, "{held}");
    }
}

/// A `maddr` named in another spelling is the `maddr`: held to a host, and
/// where the request goes.
#[test]
fn a_maddr_spelled_with_escapes_is_the_maddr() {
    assert!(Uri::parse(&SipStr::owned("sip:bob@h.example;%6Daddr=a%20b")).is_err());
    let read = uri("sip:bob@h.example;%6DADDR=192.0.2.9;Transport=TCP");
    assert_eq!(read.next_hop(), ("192.0.2.9", 5060));
    assert_eq!(read.without_own_maddr().to_string(), "sip:bob@h.example");
}

/// §25.1 gives `transport`, `user` and `method` a token form, so a token value
/// reads there; any other parameter's value is `paramchar`.
#[test]
fn a_token_value_reads_where_the_grammar_gives_one() {
    for text in ["sip:a@h;transport=%", "sip:a@h;user=`x`", "sip:a@h;method=X'Y"] {
        uri(text);
    }
    assert!(Uri::parse(&SipStr::owned("sip:a@h;x=a`b")).is_err());
}

/// RFC 3261 §16.4: the `maddr` goes with any non-default port or transport.
#[test]
fn past_its_own_maddr_a_uri_keeps_every_other_part() {
    for (text, past) in [
        ("sip:bob@h.example;maddr=192.0.2.9", "sip:bob@h.example"),
        ("sip:bob@h.example:5060;maddr=192.0.2.9", "sip:bob@h.example:5060"),
        ("sip:bob@h.example:5080;maddr=192.0.2.9;user=phone", "sip:bob@h.example;user=phone"),
        ("sip:bob@h.example;transport=tcp;maddr=192.0.2.9;lr", "sip:bob@h.example;lr"),
        ("sip:bob@h.example;transport=UDP;maddr=192.0.2.9", "sip:bob@h.example;transport=UDP"),
        ("sip:bob@[2001:db8::1]:5080;maddr=192.0.2.9", "sip:bob@[2001:db8::1]"),
    ] {
        assert_eq!(uri(text).without_own_maddr().to_string(), past, "{text}");
    }
}

/// A whole `hostport` (RFC 3261 §25.1): an IPv6 reference only bracketed,
/// held bare; the port as written, from 1 to 65535.
#[test]
fn a_whole_hostport_reads_by_the_uri_host_grammar() {
    for (text, host, port) in [
        ("192.0.2.7:5060", "192.0.2.7", Some(5060)),
        ("[2001:db8::7]:5070", "2001:db8::7", Some(5070)),
        ("[2001:db8::7]", "2001:db8::7", None),
        ("proxy.example.com:65535", "proxy.example.com", Some(65535)),
        ("proxy.example.com", "proxy.example.com", None),
    ] {
        let read = HostPort::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!((read.host(), read.port()), (host, port), "{text}");
    }
    for refused in [
        "2001:db8::7:5060",
        "[2001:db8::7",
        "[]:5060",
        ":5060",
        "",
        "host:0",
        "host:65536",
        "host:",
        "host:50x",
        "host:5060;transport=udp",
        "host:5060 ",
        "-host:5060",
    ] {
        assert!(HostPort::parse(refused).is_err(), "{refused:?} reads");
    }
}

/// A whole `host` (RFC 3261 §25.1) in its role: no port and no byte after
/// it; an identity's top label may lead with a digit, a target's may not.
#[test]
fn a_whole_host_reads_by_the_uri_host_grammar_in_its_role() {
    for (text, host) in [
        ("192.0.2.7", "192.0.2.7"),
        ("[2001:db8::7]", "2001:db8::7"),
        ("proxy.example.com", "proxy.example.com"),
    ] {
        let read = HostPort::read_host(text, UriRole::Target);
        assert_eq!(read.as_ref().map(SipStr::as_str), Ok(host), "{text}");
    }
    for refused in
        ["", "host:5060", "exa?mple.com", "a;b=c", "2001:db8::7", "[2001:db8::7", "-host", "a b"]
    {
        assert!(HostPort::read_host(refused, UriRole::Target).is_err(), "{refused:?} reads");
    }
    assert!(HostPort::read_host("example.1com", UriRole::Target).is_err());
    let identity = HostPort::read_host("example.1com", UriRole::Identity);
    assert_eq!(identity.as_ref().map(SipStr::as_str), Ok("example.1com"));
}

/// A whole `port`: digits only, 1 to 65535.
#[test]
fn a_whole_port_reads_from_1_to_65535() {
    assert_eq!(HostPort::read_port("5060"), Ok(5060));
    assert_eq!(HostPort::read_port("65535"), Ok(65535));
    for refused in ["", "0", "65536", "99999", "abc", "50x", " 5060", "+5060"] {
        assert!(HostPort::read_port(refused).is_err(), "{refused:?} reads");
    }
}

#[test]
fn the_user_without_password_keeps_its_own_parameters() {
    let u = uri("sip:+15550100;npdi;rn=+15550199:pw@192.0.2.1;user=phone");
    assert_eq!(u.user(), Some("+15550100;npdi;rn=+15550199:pw"));
    assert_eq!(u.user_without_password(), Some("+15550100;npdi;rn=+15550199"));
    let u = uri("sip:5550100;phone-context=example.com@192.0.2.1");
    assert_eq!(u.user_without_password(), Some("5550100;phone-context=example.com"));
    assert_eq!(uri("sip:alice:@192.0.2.1").user_without_password(), Some("alice"));
    assert_eq!(uri("sip:192.0.2.1").user_without_password(), None);
}

#[test]
fn a_uri_at_another_host_keeps_its_user_and_a_tel_subscriber_rides_the_user_part() {
    let at = |s: &str| uri(s).sip_at("192.0.2.5", 5070).to_string();
    assert_eq!(
        at("tel:+1-555-0100;isub=12;phone-context=+1"),
        "sip:+1-555-0100;isub=12;phone-context=+1@192.0.2.5:5070;user=phone"
    );
    assert_eq!(
        at("tel:5550100;phone-context=example.com"),
        "sip:5550100;phone-context=example.com@192.0.2.5:5070;user=phone"
    );
    assert_eq!(at("sip:bob;x=1@example.com;transport=udp"), "sip:bob;x=1@192.0.2.5:5070");
    assert_eq!(at("sip:example.com"), "sip:192.0.2.5:5070");
}
