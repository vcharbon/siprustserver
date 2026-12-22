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
        captured_headers(&headers, &names, &[], CaptureLimits::default()),
        [whole("Allow", "INVITE, ACK"), whole("Allow", "BYE"), whole("Privacy", "id")]
    );
}

#[test]
fn an_extension_name_matches_its_own_spelling_only() {
    let headers = [line("X-Custom", "one"), line("x-custom", "two"), line("X-Other", "no")];
    let names = [HeaderName::from("X-Custom")];
    assert_eq!(
        captured_headers(&headers, &names, &[], CaptureLimits::default()),
        [whole("X-Custom", "one"), whole("X-Custom", "two")]
    );
}

#[test]
fn no_names_captures_nothing() {
    let headers = [line("Allow", "INVITE")];
    assert!(captured_headers(&headers, &[], &[], CaptureLimits::default()).is_empty());
}

#[test]
fn a_value_at_its_bound_is_whole_and_one_byte_over_is_cut_and_marked() {
    let names = [HeaderName::Allow];
    let of = |value: &str| captured_headers(&[line("Allow", value)], &names, &[], limits(8, 1_000));
    assert_eq!(of("12345678"), [whole("Allow", "12345678")]);
    assert_eq!(of("123456789"), [cut("Allow", "12345678")]);
}

/// `é` is two bytes: one that ends on the bound is kept, one astride it goes
/// whole.
#[test]
fn a_cut_falls_on_a_character_boundary() {
    let names = [HeaderName::Allow];
    let of = |value: &str| captured_headers(&[line("Allow", value)], &names, &[], limits(8, 1_000));
    assert_eq!(of("123456é"), [whole("Allow", "123456é")]);
    assert_eq!(of("123456é9"), [cut("Allow", "123456é")]);
    assert_eq!(of("1234567é"), [cut("Allow", "1234567")]);
}

/// `Allow` twice and `Privacy` once, charged 37 + 37 + 39 bytes and their
/// values: the name that asks for the most loses the byte over.
#[test]
fn an_entry_at_its_bound_is_whole_and_one_byte_over_is_cut_and_marked() {
    let names = [HeaderName::Allow, HeaderName::Privacy];
    let of = |last: &str| {
        let headers = [line("Allow", "1234"), line("Allow", "5678"), line("Privacy", last)];
        captured_headers(&headers, &names, &[], limits(100, 37 + 37 + 39 + 4 + 4 + 4))
    };
    assert_eq!(
        of("abcd"),
        [whole("Allow", "1234"), whole("Allow", "5678"), whole("Privacy", "abcd")]
    );
    assert_eq!(
        of("abcde"),
        [whole("Allow", "1234"), cut("Allow", "567"), whole("Privacy", "abcde")]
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
    let kept = captured_headers(&headers, &names, &[], limits(64, 1_000));
    assert!(charged(&kept) <= 1_000, "{} lines charged {}", kept.len(), charged(&kept));
    let (privacy, allows) = kept.split_last().expect("lines are kept");
    let (last, before) = allows.split_last().expect("Allow lines are kept");
    assert_eq!(before.len(), 24, "25 lines of 37 bytes beside the 39 of Privacy");
    assert!(before.iter().all(|h| *h == whole("Allow", "")));
    assert_eq!(*last, cut("Allow", ""));
    assert_eq!(privacy.name, "Privacy");
}

/// Long values share what the entry holds beside the names that ask for less:
/// `Privacy` and `Accept` are whole, and the two others keep equal parts,
/// wherever each stands in the list.
#[test]
fn names_that_ask_for_more_than_their_share_get_equal_parts() {
    let headers = [
        line("Allow", &"a".repeat(400)),
        line("Privacy", "id"),
        line("Supported", &"s".repeat(400)),
        line("Accept", "text/plain"),
    ];
    let names = [HeaderName::Allow, HeaderName::Privacy, HeaderName::Supported, HeaderName::Accept];
    let charged_ahead = 37 + 39 + 41 + 38;
    let kept = captured_headers(&headers, &names, &[], limits(400, charged_ahead + 12 + 200));
    assert_eq!(
        kept,
        [
            cut("Allow", &"a".repeat(100)),
            whole("Privacy", "id"),
            cut("Supported", &"s".repeat(100)),
            whole("Accept", "text/plain"),
        ]
    );
}

/// `Reason` is last in the list and served first: each of its lines is whole
/// beside names whose lines would fill the entry.
#[test]
fn a_name_served_first_keeps_its_lines_beside_stuffed_ones() {
    let q850 = "Q.850;cause=16;text=\"Normal call clearing\"";
    let sip = "SIP;cause=200;text=\"Call completed elsewhere\"";
    let mut headers = vec![line("Allow", &"a".repeat(400)); 8];
    headers.extend([line("Reason", sip), line("Reason", q850)]);
    let names = [HeaderName::Allow, HeaderName::Reason];
    let kept = captured_headers(&headers, &names, &[HeaderName::Reason], limits(130, 400));
    let reasons: Vec<_> = kept.iter().filter(|h| h.name == "Reason").cloned().collect();
    assert_eq!(reasons, [whole("Reason", sip), whole("Reason", q850)]);
    assert!(charged(&kept) <= 400, "charged {}", charged(&kept));
}

/// A name served first takes one value's bound ahead of the others at most,
/// and past it only what they leave.
#[test]
fn a_name_served_first_starves_no_other() {
    let reasons = vec![line("Reason", &"r".repeat(100)); 6];
    let names = [HeaderName::Privacy, HeaderName::Reason];
    let entry = 39 + 38 + 100 + 60;
    let of = |privacy: &str| {
        let mut headers = reasons.clone();
        headers.push(line("Privacy", privacy));
        captured_headers(&headers, &names, &[HeaderName::Reason], limits(100, entry))
    };
    let long = "p".repeat(60);
    let [two, three] = [31, 27].map(|bytes| cut("Reason", &"r".repeat(bytes)));
    assert_eq!(of(&long), [whole("Privacy", &long), two.clone(), two]);
    assert_eq!(of("id"), [whole("Privacy", "id"), three.clone(), three.clone(), three]);
}

/// Two causes, one with a text that fills a value's bound: the short one is
/// whole and the long one keeps its cause, whichever line comes first.
#[test]
fn a_long_line_of_a_name_served_first_leaves_its_other_line_whole() {
    let long = format!("SIP;cause=200;text=\"{}\"", "t".repeat(470));
    let (sip, q850) = (line("Reason", &long), line("Reason", "Q.850;cause=16"));
    let (sip_cut, q850_whole) = (cut("Reason", "SIP;cause=200"), whole("Reason", "Q.850;cause=16"));
    for (sent, expected) in [
        ([sip.clone(), q850.clone()], [sip_cut.clone(), q850_whole.clone()]),
        ([q850, sip], [q850_whole, sip_cut]),
    ] {
        let mut headers = vec![line("Allow", &"a".repeat(1_500)); 8];
        headers.extend(sent);
        let names = [HeaderName::Allow, HeaderName::Reason];
        let kept = captured_headers(&headers, &names, &[HeaderName::Reason], limits(512, 1_000));
        let reasons: Vec<_> = kept.iter().filter(|h| h.name == "Reason").cloned().collect();
        assert_eq!(reasons, expected);
        assert!(charged(&kept) <= 1_000, "charged {}", charged(&kept));
    }
}

/// A flood of lines under a name served first leaves out the later ones, and
/// each line kept still reads as a cause.
#[test]
fn many_lines_of_a_name_served_first_keep_a_readable_start_each() {
    let long = format!("Q.850;cause=16;text=\"{}\"", "t".repeat(100));
    let headers = vec![line("Reason", &long); 100];
    let names = [HeaderName::Reason];
    let kept = captured_headers(&headers, &names, &names, limits(512, 38 + 512));
    assert!(kept.len() >= 2, "{kept:?}");
    assert!(kept.iter().all(|h| *h == cut("Reason", "Q.850;cause=16")), "{kept:?}");
    assert!(charged(&kept) <= 38 + 512, "charged {}", charged(&kept));
}

/// A cut keeps the elements that end within the bound, so what is left never
/// reads as another value; a separator in a quoted string or between angle
/// brackets ends none, but one behind a quote or a bracket that never closes
/// does.
#[test]
fn a_cut_keeps_whole_elements_only() {
    let kept_of = |value: &str, bound: usize| {
        let names = [HeaderName::Reason];
        let kept =
            captured_headers(&[line("Reason", value)], &names, &[], limits(bound, usize::MAX));
        assert!(kept.iter().all(|h| h.truncated), "{kept:?}");
        kept.into_iter().map(|h| h.value).collect::<Vec<_>>()
    };
    for (value, bound, kept) in [
        ("Q.850;cause=16;text=\"x\"", 13, "Q.850"),
        ("Q.850;cause=16;text=\"x\"", 14, "Q.850;cause=16"),
        ("Q.850;cause=16;text=\"x\"", 22, "Q.850;cause=16"),
        ("INVITE, ACK, BYE", 10, "INVITE"),
        ("INVITE, ACK, BYE", 3, ""),
        ("SIP;text=\"a;b,c\\\";d\";cause=1", 19, "SIP"),
        ("SIP;text=\"a;b,c\\\";d\";cause=1", 21, "SIP;text=\"a;b,c\\\";d\""),
        ("<sip:a@h;user=phone>;x=1", 23, "<sip:a@h;user=phone>"),
        ("<sip:a@h;user=phone>;x=1", 19, ""),
        ("Q.850;x=\"a;cause=127", 19, "Q.850;x=\"a"),
        ("\"Q.850;cause=127", 15, "\"Q.850"),
        ("SIP;x=\"a;b\";y=\"\\\";cause=127", 26, "SIP;x=\"a;b\";y=\"\\\""),
        ("SIP;x=\"a;b\";y=\"\\\";cause=127", 10, "SIP"),
        ("<sip:a@h;cause=127", 17, "<sip:a@h"),
        ("no-separator", 5, "no-se"),
    ] {
        assert_eq!(kept_of(value, bound), [kept], "{value} within {bound} B");
    }
}
