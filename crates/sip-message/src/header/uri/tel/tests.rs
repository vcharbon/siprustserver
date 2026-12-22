use super::super::{HostPort, Uri};
use crate::sip_str::SipStr;

fn uri(s: &str) -> Uri {
    Uri::parse(&SipStr::owned(s)).unwrap_or_else(|e| panic!("{s}: {}", e.reason))
}

/// `tel` converted at `host`, rendered, after checking that the rendering
/// reads back as a SIP URI whose user part, without a password, is the
/// whole subscriber.
fn converted_at(tel: &str, host: HostPort) -> Option<String> {
    let sip = Uri::sip_from_tel(&uri(tel), host)?.to_string();
    let read = uri(&sip);
    assert_eq!(read.scheme(), "sip", "{sip}");
    assert_eq!(read.user_without_password(), read.user(), "{sip}: the subscriber holds no `:`");
    Some(sip)
}

fn converted(tel: &str) -> Option<String> {
    converted_at(tel, HostPort::new("foo.com", None))
}

#[test]
fn the_whole_subscriber_and_its_parameters_become_the_user_part() {
    assert_eq!(
        converted("tel:+358-555-1234567;postd=pp22").as_deref(),
        Some("sip:+358-555-1234567;postd=pp22@foo.com;user=phone")
    );
}

#[test]
fn a_case_insensitive_portion_is_folded_to_lower_case() {
    assert_eq!(
        converted("tel:+358-555-1234567;POSTD=PP22").as_deref(),
        Some("sip:+358-555-1234567;postd=pp22@foo.com;user=phone")
    );
}

#[test]
fn isub_then_postd_come_first_in_either_order() {
    let canonical = Some("sip:+358-555-1234567;isub=1411;postd=pp22@foo.com;user=phone");
    assert_eq!(converted("tel:+358-555-1234567;postd=pp22;isub=1411").as_deref(), canonical);
    assert_eq!(converted("tel:+358-555-1234567;isub=1411;postd=pp22").as_deref(), canonical);
}

#[test]
fn postd_comes_before_a_context_named_ahead_of_it() {
    assert_eq!(
        converted("tel:+15550100;phone-context=+1555;postd=pp22").as_deref(),
        Some("sip:+15550100;postd=pp22;phone-context=+1555@foo.com;user=phone")
    );
}

#[test]
fn isub_comes_before_an_extension_named_ahead_of_it() {
    assert_eq!(
        converted("tel:+15550100;EXT=12;isub=1411").as_deref(),
        Some("sip:+15550100;isub=1411;ext=12@foo.com;user=phone")
    );
}

#[test]
fn an_extension_comes_before_a_parameter_named_ahead_of_it() {
    assert_eq!(
        converted("tel:+15550100;cic=+15551234;ext=12").as_deref(),
        Some("sip:+15550100;ext=12;cic=+15551234@foo.com;user=phone")
    );
}

#[test]
fn the_context_comes_before_the_other_parameters() {
    assert_eq!(
        converted("tel:5550100;rn=+15550199;npdi;phone-context=+1555").as_deref(),
        Some("sip:5550100;phone-context=+1555;npdi;rn=+15550199@foo.com;user=phone")
    );
    assert_eq!(
        converted("tel:5550100;phone-context=+1555;npdi;rn=+15550199").as_deref(),
        Some("sip:5550100;phone-context=+1555;npdi;rn=+15550199@foo.com;user=phone")
    );
}

#[test]
fn the_other_parameters_are_ordered_by_name() {
    let canonical = Some("sip:+358-555-1234567;phone-context=5;tsp=a.b@foo.com;user=phone");
    assert_eq!(converted("tel:+358-555-1234567;tsp=a.b;phone-context=5").as_deref(), canonical);
    assert_eq!(converted("tel:+358-555-1234567;phone-context=5;tsp=a.b").as_deref(), canonical);
    assert_eq!(
        converted("tel:+15550100;rn=+15550199;npdi").as_deref(),
        Some("sip:+15550100;npdi;rn=+15550199@foo.com;user=phone")
    );
}

#[test]
fn a_defined_parameters_value_is_folded_to_lower_case() {
    assert_eq!(
        converted("tel:+15550100;ISUB=AB").as_deref(),
        Some("sip:+15550100;isub=ab@foo.com;user=phone")
    );
    assert_eq!(
        converted("tel:+15550100;tsp=A.B").as_deref(),
        Some("sip:+15550100;tsp=a.b@foo.com;user=phone")
    );
}

#[test]
fn a_hash_in_a_local_number_is_escaped() {
    assert_eq!(
        converted("tel:*31#;phone-context=+1555").as_deref(),
        Some("sip:*31%23;phone-context=+1555@foo.com;user=phone")
    );
}

#[test]
fn an_escaped_hash_rides_as_written() {
    assert_eq!(
        converted("tel:*31%23;phone-context=+1555").as_deref(),
        Some("sip:*31%23;phone-context=+1555@foo.com;user=phone")
    );
}

#[test]
fn a_local_number_keeps_its_context_folded() {
    assert_eq!(
        converted("tel:5550100;phone-context=Example.COM").as_deref(),
        Some("sip:5550100;phone-context=example.com@foo.com;user=phone")
    );
    assert_eq!(
        converted("tel:ABC1;phone-context=example.com").as_deref(),
        Some("sip:abc1;phone-context=example.com@foo.com;user=phone")
    );
}

#[test]
fn a_global_number_keeps_its_visual_separators() {
    assert_eq!(
        converted("tel:+1-555-(0100)").as_deref(),
        Some("sip:+1-555-(0100)@foo.com;user=phone")
    );
}

#[test]
fn a_byte_no_user_part_holds_raw_is_escaped() {
    assert_eq!(
        converted("tel:+15550100;isub=a:b@c[1]").as_deref(),
        Some("sip:+15550100;isub=a%3Ab%40c%5B1%5D@foo.com;user=phone")
    );
}

#[test]
fn an_escape_is_kept_and_a_lone_percent_is_escaped() {
    assert_eq!(
        converted("tel:+15550100;isub=a%2fb").as_deref(),
        Some("sip:+15550100;isub=a%2Fb@foo.com;user=phone")
    );
    assert_eq!(
        converted("tel:+15550100;isub=50%").as_deref(),
        Some("sip:+15550100;isub=50%25@foo.com;user=phone")
    );
}

#[test]
fn an_extension_parameter_keeps_the_case_of_its_value() {
    assert_eq!(
        converted("tel:+15550100;X-Tag=AbC").as_deref(),
        Some("sip:+15550100;x-tag=AbC@foo.com;user=phone")
    );
}

#[test]
fn a_question_mark_part_is_not_carried() {
    assert_eq!(converted("tel:+15550100?x=y").as_deref(), Some("sip:+15550100@foo.com;user=phone"));
}

#[test]
fn the_host_and_port_are_the_ones_given() {
    assert_eq!(
        converted_at("tel:+15550100", HostPort::new("2001:db8::1", Some(5070))).as_deref(),
        Some("sip:+15550100@[2001:db8::1]:5070;user=phone")
    );
    assert_eq!(
        converted_at("TEL:+15550100", HostPort::new("192.0.2.1", Some(5060))).as_deref(),
        Some("sip:+15550100@192.0.2.1:5060;user=phone")
    );
}

/// RFC 3261 §19.1.1 keeps `user=phone` for a telephone-subscriber: a `tel` URI
/// naming no number is a plain user, its case kept (§19.1.4).
#[test]
fn a_name_converts_to_a_plain_user() {
    assert_eq!(converted("tel:foo").as_deref(), Some("sip:foo@foo.com"));
    assert_eq!(converted("tel:Alice").as_deref(), Some("sip:Alice@foo.com"));
    assert_eq!(converted("tel:+alice").as_deref(), Some("sip:+alice@foo.com"));
    assert_eq!(converted("tel:+*31").as_deref(), Some("sip:+*31@foo.com"));
    assert_eq!(converted("tel:---").as_deref(), Some("sip:---@foo.com"));
    assert_eq!(
        converted("tel:alice;phone-context=example.com").as_deref(),
        Some("sip:alice;phone-context=example.com@foo.com")
    );
}

/// A local number with no context is a number still.
#[test]
fn a_local_number_with_no_context_keeps_the_phone_mark() {
    assert_eq!(converted("tel:5550100").as_deref(), Some("sip:5550100@foo.com;user=phone"));
    assert_eq!(converted("tel:*55").as_deref(), Some("sip:*55@foo.com;user=phone"));
}

/// An escaped character of a number is that character (RFC 3261 §19.1.4).
#[test]
fn an_escaped_number_keeps_the_phone_mark() {
    assert_eq!(converted("tel:%2A55%23").as_deref(), Some("sip:%2a55%23@foo.com;user=phone"));
    assert_eq!(converted("tel:%66oo").as_deref(), Some("sip:%66oo@foo.com"));
}

#[test]
fn a_uri_of_another_scheme_converts_to_nothing() {
    let at = HostPort::new("foo.com", None);
    assert_eq!(Uri::sip_from_tel(&uri("sip:+15550100@192.0.2.1"), at.clone()), None);
    assert_eq!(Uri::sip_from_tel(&uri("urn:service:sos"), at.clone()), None);
    assert_eq!(Uri::sip_from_tel(&Uri::opaque("tel:+15550100"), at), None);
}

#[test]
fn the_number_reads_without_its_visual_separators() {
    let number = |text: &str| uri(text).tel_number();
    assert_eq!(number("tel:+1-555-(0100)").as_deref(), Some("+15550100"));
    assert_eq!(number("tel:+1.555.0100;phone-context=example.com").as_deref(), Some("+15550100"));
    assert_eq!(number("tel:5550100;phone-context=+1").as_deref(), Some("5550100"));
    assert_eq!(number("TEL:+15550100").as_deref(), Some("+15550100"));
    assert_eq!(number("sip:+1-555-0100@192.0.2.1"), None);
}
