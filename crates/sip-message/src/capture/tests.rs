use super::*;
use crate::sip_str::SipStr;

fn line(name: &str, value: &str) -> SipHeader {
    SipHeader { name: SipStr::owned(name), value: SipStr::owned(value) }
}

fn whole(name: &str, value: &str) -> CapturedHeader {
    CapturedHeader { name: name.into(), value: value.into(), truncated: false }
}

fn cut(name: &str, value: &str) -> CapturedHeader {
    CapturedHeader { truncated: true, ..whole(name, value) }
}

fn limits(value_bytes: usize, entry_bytes: usize) -> CaptureLimits {
    CaptureLimits { value_bytes, entry_bytes }
}

/// What `kept` is charged: each line's name, value and overhead.
fn charged(kept: &[CapturedHeader]) -> usize {
    kept.iter().map(|h| h.name.len() + 32 + h.value.len()).sum()
}

#[test]
fn names_in_configured_order_then_lines_in_wire_order() {
    let headers = [
        line("Privacy", "id"),
        line("Allow", "INVITE, ACK"),
        line("Via", "SIP/2.0/UDP host"),
        line("allow", "BYE"),
    ];
    let names = [HeaderName::Allow, HeaderName::Privacy, HeaderName::Accept];
    assert_eq!(
        captured_headers(&headers, &names, CaptureLimits::default()),
        [whole("Allow", "INVITE, ACK"), whole("Allow", "BYE"), whole("Privacy", "id")]
    );
}

#[test]
fn an_extension_name_matches_its_own_spelling_only() {
    let headers = [line("X-Custom", "one"), line("x-custom", "two"), line("X-Other", "no")];
    let names = [HeaderName::from("X-Custom")];
    assert_eq!(
        captured_headers(&headers, &names, CaptureLimits::default()),
        [whole("X-Custom", "one"), whole("X-Custom", "two")]
    );
}

#[test]
fn no_names_captures_nothing() {
    let headers = [line("Allow", "INVITE")];
    assert!(captured_headers(&headers, &[], CaptureLimits::default()).is_empty());
}

#[test]
fn a_value_at_its_bound_is_whole_and_one_byte_over_is_cut_and_marked() {
    let names = [HeaderName::Allow];
    let of = |value: &str| captured_headers(&[line("Allow", value)], &names, limits(8, 1_000));
    assert_eq!(of("12345678"), [whole("Allow", "12345678")]);
    assert_eq!(of("123456789"), [cut("Allow", "12345678")]);
}

/// `é` is two bytes: one that ends on the bound is kept, one astride it goes
/// whole.
#[test]
fn a_cut_falls_on_a_character_boundary() {
    let names = [HeaderName::Allow];
    let of = |value: &str| captured_headers(&[line("Allow", value)], &names, limits(8, 1_000));
    assert_eq!(of("123456é"), [whole("Allow", "123456é")]);
    assert_eq!(of("123456é9"), [cut("Allow", "123456é")]);
    assert_eq!(of("1234567é"), [cut("Allow", "1234567")]);
}

/// `Allow` twice and `Privacy` once, charged 37 + 37 + 39 bytes and their
/// values.
#[test]
fn an_entry_at_its_bound_is_whole_and_one_byte_over_is_cut_and_marked() {
    let names = [HeaderName::Allow, HeaderName::Privacy];
    let of = |last: &str| {
        let headers = [line("Allow", "1234"), line("Allow", "5678"), line("Privacy", last)];
        captured_headers(&headers, &names, limits(100, 37 + 37 + 39 + 4 + 4 + 4))
    };
    assert_eq!(
        of("abcd"),
        [whole("Allow", "1234"), whole("Allow", "5678"), whole("Privacy", "abcd")]
    );
    assert_eq!(
        of("abcde"),
        [whole("Allow", "1234"), whole("Allow", "5678"), cut("Privacy", "abcd")]
    );
}

/// A thousand empty lines of one name: the entry's bound holds, the last line
/// kept says that others were left out, and the names after it still show
/// theirs.
#[test]
fn many_empty_lines_stay_under_the_entry_bound_and_leave_a_mark() {
    let mut headers = vec![line("Allow", ""); 1_000];
    headers.push(line("Privacy", "id"));
    let names = [HeaderName::Allow, HeaderName::Privacy];
    let kept = captured_headers(&headers, &names, limits(64, 1_000));
    assert!(charged(&kept) <= 1_000, "{} lines charged {}", kept.len(), charged(&kept));
    let (privacy, allows) = kept.split_last().expect("lines are kept");
    let (last, before) = allows.split_last().expect("Allow lines are kept");
    assert_eq!(before.len(), 25, "26 lines of 37 bytes beside the 39 of Privacy");
    assert!(before.iter().all(|h| *h == whole("Allow", "")));
    assert_eq!(*last, cut("Allow", ""));
    assert_eq!(privacy.name, "Privacy");
}

/// Values that fill the entry leave a later name's line an empty, marked value:
/// the reader sees that the message carried it.
#[test]
fn a_name_the_entry_has_no_room_for_keeps_an_empty_marked_line() {
    let headers =
        [line("Allow", &"a".repeat(60)), line("Allow", &"b".repeat(60)), line("Privacy", "id")];
    let names = [HeaderName::Allow, HeaderName::Privacy];
    let kept = captured_headers(&headers, &names, limits(64, 37 + 37 + 39 + 100));
    assert_eq!(
        kept,
        [whole("Allow", &"a".repeat(60)), cut("Allow", &"b".repeat(40)), cut("Privacy", "")]
    );
}
