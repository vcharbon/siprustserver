use super::*;

fn line(name: &str, value: &str) -> SipHeader {
    SipHeader { name: SipStr::owned(name), value: SipStr::owned(value) }
}

fn relayed_lines(lines: &[SipHeader]) -> Vec<(String, String)> {
    relayable_headers(lines, RelayScope::response())
        .into_iter()
        .map(|h| (h.name.to_string(), h.value.to_string()))
        .collect()
}

/// Each withheld option tag names the extension of a header the relay
/// withholds, and the stack advertises none of them.
#[test]
fn each_withheld_tag_is_the_extension_of_a_withheld_header() {
    for tag in WITHHELD_OPTION_TAGS {
        let header = HeaderName::known(tag).expect("the tag names a header");
        assert!(WITHHELD.contains(&header), "{tag}");
        assert!(!super::super::B2BUA_SUPPORTED.split(',').any(|t| t.contains(tag)), "{tag}");
    }
}

/// A relayed line that names only what the stack serves rides byte for byte,
/// name spelling and spacing kept.
#[test]
fn a_served_advertisement_rides_verbatim() {
    let lines = [line("Allow", "INVITE,ACK , BYE"), line("k", "timer,100rel")];
    assert_eq!(
        relayed_lines(&lines),
        [("Allow".into(), "INVITE,ACK , BYE".into()), ("k".into(), "timer,100rel".into())]
    );
}

/// A relayed line loses an unserved method or a withheld tag, the rest in
/// order under the line's own name; a line left naming nothing is not sent,
/// while one the peer stated empty still is.
#[test]
fn an_unserved_method_or_withheld_tag_is_dropped_from_its_line() {
    let lines = [
        line("Allow", "SUBSCRIBE, INVITE, PUBLISH, BYE"),
        line("k", "timer, Replaces, 100rel"),
        line("Supported", "replaces"),
        line("Allow", ""),
        line("X-Other", "SUBSCRIBE, replaces"),
    ];
    assert_eq!(
        relayed_lines(&lines),
        [
            ("Allow".into(), "INVITE, BYE".into()),
            ("k".into(), "timer, 100rel".into()),
            ("Allow".into(), "".into()),
            ("X-Other".into(), "SUBSCRIBE, replaces".into()),
        ]
    );
}

/// RFC 6665 §4.4.4: a party's event packages ride neither a relayed request
/// nor a relayed response, in either spelling, and the lines beside them do.
#[test]
fn allow_events_rides_no_relayed_message() {
    for name in ["Allow-Events", "u", "allow-events"] {
        assert!(!relayable(name, RelayScope::request()), "{name} on a request");
        assert!(!relayable(name, RelayScope::response()), "{name} on a response");
    }
    let lines = [line("u", "refer"), line("X-Other", "kept"), line("Allow-Events", "presence")];
    for scope in [RelayScope::request(), RelayScope::response()] {
        let kept: Vec<String> =
            relayable_headers(&lines, scope).into_iter().map(|h| h.name.to_string()).collect();
        assert_eq!(kept, ["X-Other"]);
    }
}
