use super::*;

#[test]
fn line_at_names_the_row_spanning_an_offset() {
    let raw =
        b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n\r\nv=0\r\no=- 1 1 IN IP4 h\r\n";
    assert_eq!(line_at(raw, 0).as_deref(), Some("SIP/2.0 200 OK"));
    let via_at = raw.iter().position(|&b| b == b'V').unwrap();
    assert_eq!(
        line_at(raw, via_at + 10).as_deref(),
        Some("Via: SIP/2.0/UDP h;branch=z9hG4bK1"),
        "an offset inside a row names the whole row"
    );
    let body_at = raw.len() - 3;
    assert_eq!(
        line_at(raw, body_at).as_deref(),
        Some("o=- 1 1 IN IP4 h"),
        "body lines read the same way"
    );
    assert_eq!(line_at(raw, raw.len()), None, "past the end names nothing");
}

#[test]
fn via_branches_read_the_whole_stack_top_first() {
    let raw = b"BYE sip:x SIP/2.0\r\n\
            Via: SIP/2.0/UDP p;branch=z9hG4bK-p, SIP/2.0/UDP q;received=1.2.3.4\r\n\
            v: SIP/2.0/UDP a;branch=z9hG4bK-a;rport\r\n\
            CSeq: 2 BYE\r\n\r\n";
    assert_eq!(via_branches(raw), vec!["z9hG4bK-p", "", "z9hG4bK-a"]);
}

#[test]
fn from_tag_extracts_the_from_parameter() {
    let raw = b"BYE sip:b@h SIP/2.0\r\nf: <sip:a@h>;tag=a1\r\nTo: <sip:b@h>;tag=b1\r\n\r\n";
    assert_eq!(from_tag(raw), "a1");
    assert_eq!(from_tag(b"BYE sip:b@h SIP/2.0\r\nFrom: <sip:a@h>\r\n\r\n"), "");
}

#[test]
fn to_tag_extracts_the_to_parameter() {
    assert_eq!(to_tag(b"SIP/2.0 180 X\r\nTo: <sip:b@h>;tag=abc\r\n\r\n"), "abc");
    assert_eq!(
        to_tag(b"SIP/2.0 100 Trying\r\nTo: <sip:b@h>\r\n\r\n"),
        "",
        "a tagless To yields empty"
    );
    assert_eq!(
        to_tag(b"SIP/2.0 200 OK\r\nt: <sip:b@h>;tag=Z9\r\n\r\n"),
        "Z9",
        "the compact To form is parsed"
    );
}

#[test]
fn cseq_scanners_share_one_line_walk() {
    let raw = b"BYE sip:x SIP/2.0\r\nCSeq:  7   BYE\r\n\r\n";
    assert_eq!(cseq_number(raw), Some(7));
    assert_eq!(cseq_value(raw), "CSeq: 7   BYE");
    assert_eq!(cseq_method_label(raw), "BYE");
    assert_eq!(cseq_method_label(b"OPTIONS sip:x SIP/2.0\r\n\r\n"), "none");
    assert_eq!(cseq_method_label(b"X sip:x SIP/2.0\r\nCSeq: 1 WEIRD\r\n\r\n"), "other");
}

#[test]
fn option_tags_union_rows_and_folds_into_one_set() {
    let raw = b"INVITE sip:b@h SIP/2.0\r\n\
                    Supported: 100rel, timer\r\n\
                    k: 100REL,replaces\r\n\r\n";
    assert_eq!(
        option_tags(raw, "Supported"),
        ["100rel", "timer", "replaces"],
        "rows and comma folds are one set, the compact spelling included, \
             and a repeat of a tag already in it adds nothing"
    );
    assert_eq!(option_tags(raw, "Require"), Vec::<String>::new(), "absent is empty");
}

#[test]
fn option_tags_drops_a_value_that_is_not_a_token() {
    let raw = b"INVITE sip:b@h SIP/2.0\r\nRequire: two words, timer,\r\n\r\n";
    assert_eq!(option_tags(raw, "Require"), ["timer"]);
}

/// RFC 3323 §4.2 gives `Privacy` a `;`-separated list; the reader follows
/// the header's own grammar rather than assuming a comma.
#[test]
fn option_tags_follow_the_headers_own_separator() {
    let raw = b"INVITE sip:b@h SIP/2.0\r\nPrivacy: id;user\r\n\r\n";
    assert_eq!(option_tags(raw, "Privacy"), ["id", "user"]);
}

#[test]
fn request_uri_reads_the_second_request_line_token() {
    assert_eq!(
        request_uri(b"INVITE sip:bob@10.0.0.1:5070 SIP/2.0\r\n\r\n").as_deref(),
        Some("sip:bob@10.0.0.1:5070")
    );
    assert_eq!(request_uri(b"SIP/2.0 200 OK\r\n\r\n"), None, "a response has no Request-URI");
}

/// Assemble a request with the given request-line method token and extra
/// header lines.
fn req(method: &str, headers: &str) -> Vec<u8> {
    format!(
        "{method} sip:bob@10.0.0.2:5070 SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-req\r\n\
From: <sip:alice@example.com>;tag=a1\r\n\
{headers}Call-ID: req@10.0.0.1\r\n\
CSeq: 1 {method}\r\n\
Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

#[test]
fn trace_sample_rate_reads_a_float_in_range_off_the_raw_invite() {
    for (wire, expected) in [("1", 1.0), ("0", 0.0), ("0.25", 0.25), ("  0.5 ", 0.5)] {
        let raw = req("INVITE", &format!("X-Trace-Sample: {wire}\r\n"));
        assert_eq!(trace_sample_rate(&raw), TraceSample::Rate(expected), "{wire}");
    }
}

#[test]
fn trace_sample_rate_matches_the_full_parse_readers_grammar() {
    // Absent and malformed stay apart, out-of-range is refused, the first
    // instance wins, and the header name is case-insensitive — the same
    // contract `trace_sample::trace_sample` states over a parsed request.
    assert_eq!(trace_sample_rate(&req("INVITE", "")), TraceSample::Absent);
    for bad in ["yes", "1.5", "-0.1", "NaN", "inf", "0.5,0.9", ""] {
        let raw = req("INVITE", &format!("X-Trace-Sample: {bad}\r\n"));
        assert_eq!(trace_sample_rate(&raw), TraceSample::Malformed, "{bad:?}");
    }
    let repeated = req("INVITE", "X-Trace-Sample: 0.1\r\nX-Trace-Sample: 1\r\n");
    assert_eq!(trace_sample_rate(&repeated), TraceSample::Rate(0.1));
    let lower = req("INVITE", "x-trace-sample: 0.75\r\n");
    assert_eq!(trace_sample_rate(&lower), TraceSample::Rate(0.75));
}

#[test]
fn an_over_long_value_is_malformed_by_length_alone() {
    let raw = req("INVITE", &format!("X-Trace-Sample: 0.{}\r\n", "1".repeat(64)));
    assert_eq!(trace_sample_rate(&raw), TraceSample::Malformed);
}

#[test]
fn only_an_invite_datagram_is_scanned() {
    for m in ["ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER"] {
        let raw = req(m, "X-Trace-Sample: 1\r\n");
        assert_eq!(trace_sample_rate(&raw), TraceSample::Absent, "{m} opens no trace");
    }
    assert_eq!(
        trace_sample_rate(b"SIP/2.0 200 OK\r\nX-Trace-Sample: 1\r\n\r\n"),
        TraceSample::Absent,
    );
}

#[test]
fn a_body_carrying_the_header_name_is_not_scanned() {
    let mut raw = req("INVITE", "");
    raw.extend_from_slice(b"X-Trace-Sample: 1\r\n");
    assert_eq!(trace_sample_rate(&raw), TraceSample::Absent, "the scan stops at the body");
}

#[test]
fn header_values_reads_every_row_in_wire_order() {
    let raw = b"CANCEL sip:x SIP/2.0\r\n\
                    Route: <sip:p1@h;lr>\r\n\
                    Route: <sip:p2@h;lr>, <sip:p3@h;lr>\r\n\
                    Call-ID: c1\r\n\r\nRoute: <sip:body@h>\r\n";
    assert_eq!(
        header_values(raw, "route"),
        vec!["<sip:p1@h;lr>".to_string(), "<sip:p2@h;lr>, <sip:p3@h;lr>".to_string()],
        "one entry per row, comma folds kept whole, the scan stops at the body",
    );
    assert!(header_values(raw, "record-route").is_empty(), "an absent header reads empty");
}

#[test]
fn header_values_reads_the_compact_spelling_too() {
    // `m` is Contact (RFC 3261 §20): a REGISTER's binding is the sender's
    // whichever name it wrote, so both rows are read, in wire order.
    let raw = b"REGISTER sip:h SIP/2.0\r\n\
                    Contact: <sip:a@1>\r\n\
                    m: <sip:a@2>\r\n\
                    Call-ID: c1\r\n\r\n";
    assert_eq!(
        header_values(raw, "contact"),
        vec!["<sip:a@1>".to_string(), "<sip:a@2>".to_string()],
    );
}

/// Every row past the start line, in wire order: a compact name expanded, a
/// sender's spelling kept, a folded row read as one, the body never scanned.
#[test]
fn header_rows_reads_every_row_past_the_start_line() {
    let raw = b"INVITE sip:bob@h SIP/2.0\r\n\
                    CALL-ID: c1\r\n\
                    m: <sip:a@2>\r\n\
                    Subject: one\r\n two\r\n\
                    no colon here\r\n\r\nX-Body: b\r\n";
    let rows = header_rows(raw);
    let rows: Vec<(&str, &str)> = rows.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    assert_eq!(rows, [("CALL-ID", "c1"), ("Contact", "<sip:a@2>"), ("Subject", "one two")]);
}

#[test]
fn bottom_via_reads_the_last_value_of_the_last_row() {
    let raw = b"INVITE sip:x SIP/2.0\r\n\
                    Via: SIP/2.0/UDP p.example;branch=z9-p\r\n\
                    v: SIP/2.0/TCP q.example:5070;branch=z9-q, SIP/2.0/UDP UA.Example:5062;branch=z9-ua\r\n\r\n";
    let origin = bottom_via(raw).expect("a bottom Via");
    let sent_by = origin.sent_by.as_borrowed();
    assert_eq!((sent_by.host(), sent_by.port()), ("UA.Example", Some(5062)));
    assert_eq!((origin.branch.as_deref(), origin.depth), (Some("z9-ua"), 3));
    let one = b"INVITE sip:x SIP/2.0\r\nVia: SIP/2.0/UDP ua.example\r\n\r\n";
    let origin = bottom_via(one).expect("one Via is its own bottom");
    assert_eq!(origin.branch, None);
    assert_eq!((origin.sent_by.as_borrowed().host(), origin.depth), ("ua.example", 1));
    assert_eq!(bottom_via(b"ACK sip:x SIP/2.0\r\n\r\n"), None);
}

#[test]
fn via_branch_takes_topmost_via_only() {
    let raw = b"INVITE sip:x SIP/2.0\r\nVia: SIP/2.0/UDP a;branch=z9-top\r\nVia: SIP/2.0/UDP b;branch=z9-bot\r\n\r\n";
    assert_eq!(via_branch(raw).as_deref(), Some("z9-top"));
    assert_eq!(via_branch(b"ACK sip:x SIP/2.0\r\n\r\n"), None);
}

#[test]
fn has_header_reads_the_compact_spelling_and_an_empty_value() {
    let raw = b"INVITE sip:x SIP/2.0\r\nAllow: INVITE, ACK\r\nk: 100rel\r\n\r\n";
    assert!(has_header(raw, "Allow"));
    assert!(has_header(raw, "Supported"), "the `k` compact form is the Supported header");
    assert!(!has_header(raw, "Require"));
    assert!(
        has_header(b"INVITE sip:x SIP/2.0\r\nSupported:\r\n\r\n", "Supported"),
        "an empty value is still an advertised header",
    );
}

#[test]
fn name_addr_uri_drops_the_headers_own_parameters() {
    let raw = b"BYE sip:x SIP/2.0\r\n\
                    From: \"A\" <sip:alice@atlanta.com>;tag=at\r\n\
                    t: sip:bob@biloxi.com;tag=bt\r\n\r\n";
    assert_eq!(name_addr_uri(raw, "From").as_deref(), Some("sip:alice@atlanta.com"));
    assert_eq!(
        name_addr_uri(raw, "To").as_deref(),
        Some("sip:bob@biloxi.com"),
        "a bare addr-spec's `;tag=` is the header's parameter, not the URI's",
    );
    assert_eq!(name_addr_uri(raw, "Contact"), None, "an absent header reads None");
}

#[test]
fn address_user_reads_an_address_value() {
    assert_eq!(address_user("sip:+15550100@pool.example").as_deref(), Some("+15550100"));
    assert_eq!(
        address_user("\"Pool\" <sip:+15550100@pool.example>;tag=1").as_deref(),
        Some("+15550100")
    );
    assert_eq!(address_user("sip:pool.example"), None, "a userless URI");
    assert_eq!(address_user("not an address"), None);
}

/// The user compares unescaped (RFC 3261 §19.1.4), and a tel URI's user is
/// its subscriber number before any `;` parameter.
#[test]
fn address_user_unescapes_and_reads_tel_uris() {
    assert_eq!(address_user("sip:%2B1555010@h").as_deref(), Some("+1555010"));
    assert_eq!(address_user("<sip:%2b1555%30%31@h>;tag=1").as_deref(), Some("+155501"));
    assert_eq!(address_user("tel:+1555010").as_deref(), Some("+1555010"));
    // Visual separators stay: the user is compared as written.
    assert_eq!(address_user("tel:+1-555-010").as_deref(), Some("+1-555-010"));
    assert_eq!(address_user("sip:+1-555-010@h").as_deref(), Some("+1-555-010"));
    assert_eq!(
        address_user("\"T\" <tel:+1555010;phone-context=example.com>;tag=2").as_deref(),
        Some("+1555010")
    );
    assert_eq!(
        from_user(b"INVITE sip:x@h SIP/2.0\r\nf: <tel:+1555010>;tag=3\r\n\r\n").as_deref(),
        Some("+1555010")
    );
}

#[test]
fn from_user_reads_the_from_uri_user_in_every_spelling() {
    let with = |from: &str| {
        format!("INVITE sip:x@h SIP/2.0\r\n{from}\r\nTo: <sip:other@h>\r\n\r\n").into_bytes()
    };
    let cases = [
        ("From: <sip:+1555010@a.example>;tag=1", "name-addr"),
        ("From: sip:+1555010@a.example;tag=1", "bare addr-spec"),
        ("f: <sip:+1555010@a.example>;tag=1", "compact form"),
        ("From: \"Caller Name\" <sip:+1555010@b.example:5070>;tag=9", "quoted display name"),
        ("From: Caller <sip:+1555010@c.example;user=phone>;tag=x", "token display name"),
    ];
    for (row, shape) in cases {
        assert_eq!(from_user(&with(row)).as_deref(), Some("+1555010"), "{shape}: {row}");
    }
    assert_eq!(from_user(&with("From: <sip:a.example>;tag=1")), None, "a userless URI");
    assert_eq!(
        from_user(b"INVITE sip:x@h SIP/2.0\r\nTo: <sip:+1555010@h>\r\n\r\n"),
        None,
        "an absent From reads None, whatever the To carries",
    );
}

#[test]
fn route_uris_splits_a_comma_fold_and_reads_loose_routing() {
    // One row, two hops; only the first advertises `;lr`, and `;lrx` is a
    // different parameter — a substring scan would call it loose.
    let raw = b"BYE sip:x SIP/2.0\r\n\
                    Route: <sip:p@host;lr>, <sip:q@h2>\r\n\
                    Route: <sip:r@h3:5080;lrx>\r\n\r\n";
    let hops = route_uris(raw, "Route").expect("every row reads");
    assert_eq!(hops.len(), 3, "{hops:?}");
    assert_eq!((hops[0].host.as_str(), hops[0].port), ("host", 5060));
    assert!(hops[0].loose);
    assert!(!hops[1].loose);
    assert_eq!((hops[2].host.as_str(), hops[2].port), ("h3", 5080));
    assert!(!hops[2].loose, "`;lrx` is not `;lr`");
    assert_eq!(
        route_uris(raw, "Record-Route"),
        Some(Vec::new()),
        "an absent header reads as no hops",
    );
    assert_eq!(
        route_uris(b"BYE sip:x SIP/2.0\r\nRoute: <sip:p@h;lr\r\n\r\n", "Route"),
        None,
        "a row no reader accepts names no hop",
    );
}

#[test]
fn route_rows_locate_each_row_in_the_raw_bytes() {
    let raw = b"INVITE sip:x SIP/2.0\r\n\
                    Via: SIP/2.0/UDP 10.0.0.9:5080;branch=z9hG4bK-p\r\n\
                    Record-Route: <sip:10.0.0.9:5080;w_bak=b2;lr>, <sip:10.0.0.7;lr>\r\n\
                    CSeq: 1 INVITE\r\n\
                    Record-Route: <sip:10.0.0.9:5080;lr\r\n\
                    Content-Length: 0\r\n\r\n\
                    Record-Route: <sip:body;lr>\r\n";
    let rows = route_rows(raw, "Record-Route");
    assert_eq!(rows.len(), 2, "the body's look-alike is past the blank line: {rows:?}");
    let text = |r: &RouteRow| String::from_utf8_lossy(&raw[r.span.clone()]).into_owned();
    assert_eq!(
        text(&rows[0]),
        "Record-Route: <sip:10.0.0.9:5080;w_bak=b2;lr>, <sip:10.0.0.7;lr>\r\n"
    );
    let hops = rows[0].hops.as_ref().expect("a readable row names its hops");
    assert_eq!(hops.len(), 2, "a comma fold is split: {hops:?}");
    assert_eq!((hops[0].host.as_str(), hops[0].port), ("10.0.0.9", 5080));
    assert_eq!((hops[1].host.as_str(), hops[1].port), ("10.0.0.7", 5060));
    assert_eq!(text(&rows[1]), "Record-Route: <sip:10.0.0.9:5080;lr\r\n");
    assert_eq!(rows[1].hops, None, "a row no reader accepts still has its span");
    assert!(route_rows(raw, "Route").is_empty(), "an absent header has no rows");
}

#[test]
fn request_uri_facts_resolve_the_default_port() {
    let facts = request_uri_facts(b"BYE sip:bob@10.0.0.2 SIP/2.0\r\n\r\n").expect("reads");
    assert_eq!((facts.host.as_str(), facts.port), ("10.0.0.2", 5060));
    assert_eq!(facts.uri, "sip:bob@10.0.0.2");
    assert_eq!(request_uri_facts(b"SIP/2.0 200 OK\r\n\r\n"), None, "a response has no Request-URI",);
}

#[test]
fn via_rport_keeps_the_four_states_apart() {
    let via = |v: &str| format!("OPTIONS sip:x SIP/2.0\r\nVia: {v}\r\n\r\n").into_bytes();
    assert_eq!(via_rport(&via("SIP/2.0/UDP h;branch=z9")), ViaRport::Absent);
    assert_eq!(via_rport(&via("SIP/2.0/UDP h;branch=z9;rport")), ViaRport::Requested);
    assert_eq!(via_rport(&via("SIP/2.0/UDP h;branch=z9;rport=5060")), ViaRport::Observed(5060),);
    assert_eq!(via_rport(&via("SIP/2.0/UDP h;branch=z9;rport=x")), ViaRport::Unreadable);
    assert_eq!(
        via_rport(b"OPTIONS sip:x SIP/2.0\r\nCall-ID: c\r\n\r\n"),
        ViaRport::Absent,
        "no Via names no rport",
    );
    let two = b"OPTIONS sip:x SIP/2.0\r\n\
                    Via: SIP/2.0/UDP top;branch=z9-t\r\n\
                    Via: SIP/2.0/UDP bot;branch=z9-b;rport=9\r\n\r\n";
    assert_eq!(via_rport(two), ViaRport::Absent, "only the top Via is read");
}

#[test]
fn body_presence_is_read_off_the_header_block() {
    let head = |extra: &str| format!("SIP/2.0 183 X\r\nCSeq: 1 INVITE\r\n{extra}\r\n").into_bytes();
    assert_eq!(content_length(&head("Content-Length: 42\r\n")), Some(42));
    assert_eq!(content_length(&head("l: 7\r\n")), Some(7), "compact spelling");
    assert_eq!(content_length(&head("Content-Length: x\r\n")), None, "unreadable");
    assert_eq!(content_length(&head("")), None, "absent");

    assert!(has_body(&head("Content-Length: 42\r\n")));
    assert!(!has_body(&head("Content-Length: 0\r\n")), "§20.14: bodiless states zero");
    assert!(!has_body(&head("")), "neither field: no body declared");
    assert!(
        has_body(&head("Content-Type: application/sdp\r\n")),
        "no readable length, but the message names the body it carries",
    );
    assert!(
        !has_body(&head("Content-Length: 0\r\nContent-Type: application/sdp\r\n")),
        "a readable length settles it",
    );
}

#[test]
fn body_is_what_follows_the_blank_line() {
    assert_eq!(body(b"INVITE sip:b SIP/2.0\r\nContent-Length: 3\r\n\r\nv=0"), Some(&b"v=0"[..]));
    assert_eq!(
        body(b"INVITE sip:b SIP/2.0\r\nContent-Length: 0\r\n\r\n"),
        Some(&b""[..]),
        "a terminated head with nothing after it carries an EMPTY body, not an unknown one"
    );
    assert_eq!(body(b"INVITE sip:b SIP/2.0\nl: 3\n\nv=0"), Some(&b"v=0"[..]), "bare LF");
    assert_eq!(body(b"INVITE sip:b SIP/2.0\r\nCSeq: 1 INVITE\r\n"), None, "unterminated");
}

/// ONE head-end rule: an empty line terminated by CR, LF or CRLF ends the
/// head, exactly where the parser's scanner ends its header block, so the
/// arm choice, the layout and the decode check never disagree on where a
/// body starts.
#[test]
fn the_head_ends_where_the_parser_s_scanner_ends_it() {
    use crate::parser::custom::scanner::header_block;
    let head_end = |raw: &[u8]| raw.len() - body(raw).expect("terminated").len();
    for raw in [
        &b"INFO sip:b SIP/2.0\r\nContent-Length: 3\r\n\r\nv=0"[..],
        b"INFO sip:b SIP/2.0\nContent-Length: 3\n\nv=0",
        b"INFO sip:b SIP/2.0\nContent-Length: 3\n\r\nv=0",
        b"INFO sip:b SIP/2.0\rContent-Length: 3\r\rv=0",
        b"INFO sip:b SIP/2.0\r\nContent-Length: 3\r\n\rv=0",
        b"INFO sip:b SIP/2.0\r\nContent-Length: 6\r\n\r\n\x00\xff\r\n\r\n",
    ] {
        let end = header_block(raw).expect("a header block").end;
        assert_eq!(head_end(raw), end, "{raw:?}");
        assert_eq!(body(raw), Some(&raw[end..]), "{raw:?}");
    }
    assert_eq!(body(b"INFO sip:b SIP/2.0\rContent-Length: 3\r"), None, "unterminated by CR");
}

#[test]
fn a_multibyte_character_before_the_cseq_line_is_read_past() {
    let raw = "INVITE sip:bob@192.0.2.20 SIP/2.0\r\nabcd\u{e9}\r\nCSeq: 7 INVITE\r\n\r\n";
    assert_eq!(cseq_number(raw.as_bytes()), Some(7));
}

#[test]
fn a_require_lists_100rel_only_when_every_row_reads() {
    let reliable = b"SIP/2.0 183 OK\r\nRequire: timer\r\nRequire: foo, 100REL\r\n\r\n";
    assert!(require_has_100rel(reliable), "any row, case aside");
    assert!(!require_has_100rel(b"SIP/2.0 183 OK\r\nRequire: timer\r\n\r\n"));
    let unreadable = b"SIP/2.0 183 OK\r\nRequire: 100rel, x y\r\n\r\n";
    assert!(!require_has_100rel(unreadable), "a row that does not read marks nothing");
    let one_bad_row = b"SIP/2.0 183 OK\r\nRequire: 100rel\r\nRequire: x y\r\n\r\n";
    assert!(!require_has_100rel(one_bad_row), "nor does a message holding one");
}

/// A status line whose SIP-Version is written in another case is a response's
/// (RFC 3261 §7.1), never a request whose method is the version.
#[test]
fn identity_reads_a_status_line_whatever_the_version_case() {
    let id = identity(b"sip/2.0 180 Ringing\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n\r\n");
    assert_eq!((id.status, id.method), (Some(180), None));
    assert_eq!(id.call_id, Some("c1"));
}

/// A refusal of an in-dialog request copies its Via rows, From, To, Call-ID
/// and CSeq, so it is that request's response; a request whose To names no
/// dialog draws none.
#[test]
fn a_refusal_answers_its_in_dialog_request() {
    let bye = b"BYE sip:a@h SIP/2.0\r\nVia: SIP/2.0/UDP s;branch=z9hG4bK-b\r\nv: SIP/2.0/UDP p;branch=z9hG4bK-p\r\n\
Max-Forwards: 70\r\nFrom: <sip:b@h>;tag=fb\r\nTo: <sip:a@h>;tag=ta\r\nCall-ID: c1\r\nCSeq: 7 BYE\r\n\
Content-Length: 0\r\n\r\n";
    let r = refusal(bye, 481, "Call/Transaction Does Not Exist").expect("a refusal");
    let (req, resp) = (identity(bye), identity(&r));
    assert_eq!(resp.status, Some(481));
    assert_eq!(
        (resp.call_id, resp.cseq, resp.cseq_method, resp.branch, resp.to_tag),
        (req.call_id, req.cseq, req.cseq_method, req.branch, req.to_tag)
    );
    assert_eq!(header_values(&r, "Via").len(), 2, "every Via, in order");
    assert_eq!(from_tag(&r), "fb");
    assert!(header_value(&r, "Max-Forwards").is_none());
    let initial = b"INVITE sip:a@h SIP/2.0\r\nVia: SIP/2.0/UDP s;branch=z9hG4bK-i\r\n\
From: <sip:b@h>;tag=fb\r\nTo: <sip:a@h>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n\r\n";
    assert!(refusal(initial, 481, "x").is_none());
}

/// A response to a CANCEL of an initial INVITE takes the tag it is given on
/// its tagless To; a To that names a tag keeps it.
#[test]
fn a_response_to_a_cancel_tags_a_tagless_to() {
    let cancel = b"CANCEL sip:a@h SIP/2.0\r\nVia: SIP/2.0/UDP s;branch=z9hG4bK-i\r\n\
From: <sip:b@h>;tag=fb\r\nTo: <sip:a@h>\r\nCall-ID: c1\r\nCSeq: 1 CANCEL\r\n\r\n";
    assert!(response_to(cancel, 481, "x", "").is_none(), "a tagless To needs a tag");
    let r = response_to(cancel, 481, "Call/Transaction Does Not Exist", "t9").unwrap();
    let (req, resp) = (identity(cancel), identity(&r));
    assert_eq!((resp.status, resp.to_tag), (Some(481), Some("t9")));
    assert_eq!(
        (resp.call_id, resp.cseq, resp.cseq_method, resp.branch),
        (req.call_id, req.cseq, req.cseq_method, req.branch)
    );
    assert_eq!(header_value(&r, "To").as_deref(), Some("<sip:a@h>;tag=t9"));
    let in_dialog = b"CANCEL sip:a@h SIP/2.0\r\nVia: SIP/2.0/UDP s;branch=z9hG4bK-r\r\n\
From: <sip:b@h>;tag=fb\r\nTo: <sip:a@h>;tag=ta\r\nCall-ID: c1\r\nCSeq: 5 CANCEL\r\n\r\n";
    let r = response_to(in_dialog, 200, "OK", "t9").unwrap();
    assert_eq!(identity(&r).to_tag, Some("ta"), "the dialog's tag stands");
    assert!(response_to(&r, 200, "OK", "t9").is_none(), "a response draws none");
}

/// A header block folded and spaced as RFC 3261 §7.3.1 and §25.1 allow reads
/// as its tidy form: the fold is one SP, and `SEMI` and `EQUAL` take
/// whitespace around them.
#[test]
fn a_folded_and_spaced_head_reads_as_its_tidy_form() {
    let raw = b"INVITE sip:bob@h SIP/2.0\r\n\
Via \t:  SIP/2.0/UDP h:5060 \r\n\t; branch = z9hG4bK-1 \r\n\t; rport\r\n\
From:  \"a;tag=no\" <sip:alice@h;transport=udp> \r\n\t; tag = t1\r\n\
To: <sip:bob@h>\r\n\
Call-ID: c1@h\r\n\
CSeq :\t1 INVITE\r\n\
Supported: 100rel\r\n\
Supported: timer\r\n\r\nv=0\r\n";
    assert_eq!(via_branch(raw).as_deref(), Some("z9hG4bK-1"));
    assert_eq!(via_branches(raw), vec!["z9hG4bK-1".to_string()]);
    assert_eq!(from_tag(raw), "t1");
    assert_eq!(to_tag(raw), "");
    assert_eq!(call_id(raw).as_deref(), Some("c1@h"));
    assert_eq!(cseq_number(raw), Some(1));
    assert_eq!(cseq_method_token(raw).as_deref(), Some("INVITE"));
    assert_eq!(header_values(raw, "supported"), vec!["100rel".to_string(), "timer".to_string()]);
}

/// A datagram's identity reads through folded rows: the top Via's branch on
/// its continuation line, the From and To tags past spaced parameters.
#[test]
fn an_identity_reads_through_folded_rows() {
    let raw = b"SIP/2.0 180 Ringing\r\n\
Via \t:  SIP/2.0/UDP h:5060 \r\n\t; branch = z9hG4bK-1 \r\n\t; rport\r\n\
To: <sip:bob@h> \r\n\t; tag = b1\r\n\
Call-ID:\r\n c1@h\r\n\
CSeq :\t7\r\n INVITE\r\n\r\nv=0\r\n";
    let id = identity(raw);
    assert_eq!(id.status, Some(180));
    assert_eq!(id.branch, Some("z9hG4bK-1"));
    assert_eq!(id.to_tag, Some("b1"));
    assert_eq!(id.call_id, Some("c1@h"));
    assert_eq!((id.cseq, id.cseq_method), (Some(7), Some("INVITE")));
}

/// The Event and Subscription-State a NOTIFY states read through their value
/// readers: compact `o` included, the package compared byte by byte, the
/// parameters as written; an absent or unreadable row reads as none.
#[test]
fn a_notify_states_its_event_and_subscription_state() {
    let raw = b"NOTIFY sip:a@h SIP/2.0\r\n\
o: refer;id=7\r\n\
Subscription-State: pending ; expires=3600\r\n\
Content-Type: message/sipfrag;version=2.0\r\n\
Content-Length: 20\r\n\r\nSIP/2.0 100 Trying\r\n";
    let package = event(raw).expect("compact o reads");
    assert!(package.is("refer") && !package.is("Refer"), "RFC 6665 §8.2.1: byte by byte");
    assert_eq!(package.params().value("id"), Some("7"));
    let state = subscription_state(raw).expect("the state reads");
    assert!(state.is("pending"));
    assert_eq!(state.params().value("expires"), Some("3600"));
    assert!(content_type_is(raw, "message/sipfrag"), "the media type, its parameters aside");

    let terminated =
        b"NOTIFY sip:a@h SIP/2.0\r\nSubscription-State: terminated;reason=noresource\r\n\r\n";
    assert_eq!(event(terminated), None, "no Event row");
    let state = subscription_state(terminated).unwrap();
    assert_eq!((state.token(), state.params().value("reason")), ("terminated", Some("noresource")));
    assert_eq!(
        subscription_state(b"NOTIFY sip:a@h SIP/2.0\r\nSubscription-State: ;x\r\n\r\n"),
        None
    );
}

/// The Refer-Sub a REFER or its 2xx states reads through its value reader, in
/// any case; an absent row reads as none.
#[test]
fn a_refer_transaction_states_its_refer_sub() {
    let raw = b"SIP/2.0 202 Accepted\r\nRefer-Sub: FALSE;x=1\r\n\r\n";
    assert!(refer_sub(raw).expect("the row reads").is("false"));
    assert!(refer_sub(b"REFER sip:b@h SIP/2.0\r\nRefer-Sub: true\r\n\r\n").unwrap().is("true"));
    assert_eq!(refer_sub(b"REFER sip:b@h SIP/2.0\r\n\r\n"), None);
}

/// A list header's values are counted per value, not per row: a comma inside
/// `<...>` or a quoted string is data, and an unreadable value still counts.
#[test]
fn list_values_split_each_row_at_its_top_level_commas() {
    let raw = b"REFER sip:b@h SIP/2.0\r\n\
Refer-To: <sip:c@h?X=a,b>, \"C, D\" <sip:d@h>\r\n\
r: <sip:e@h\r\n\r\n";
    assert_eq!(
        list_values(raw, "Refer-To"),
        vec!["<sip:c@h?X=a,b>", "\"C, D\" <sip:d@h>", "<sip:e@h"],
    );
    assert!(list_values(b"REFER sip:b@h SIP/2.0\r\n\r\n", "Refer-To").is_empty());
}

/// An INFO names one package by its name; a legacy INFO names none.
#[test]
fn an_info_names_its_package_by_name() {
    let raw = b"INFO sip:b@h SIP/2.0\r\nInfo-Package: Foo;p=1\r\n\r\n";
    assert_eq!(info_package(raw).as_deref(), Some("foo"));
    assert_eq!(info_package(b"INFO sip:b@h SIP/2.0\r\n\r\n"), None);
    assert_eq!(info_package(b"INFO sip:b@h SIP/2.0\r\nInfo-Package: \r\n\r\n"), None);
}

/// Recv-Info states a set over every row; an empty row states the empty set,
/// which differs from no Recv-Info at all (RFC 6086 §5.2.2).
#[test]
fn recv_info_tells_an_empty_set_from_none_stated() {
    let raw = b"INVITE sip:b@h SIP/2.0\r\nRecv-Info: foo, Bar;x=1\r\nRecv-Info: baz\r\n\r\n";
    assert_eq!(recv_info(raw), Some(vec!["foo".into(), "bar".into(), "baz".into()]));
    assert_eq!(recv_info(b"SIP/2.0 469 Bad Info Package\r\nRecv-Info:\r\n\r\n"), Some(vec![]));
    assert_eq!(recv_info(b"SIP/2.0 469 Bad Info Package\r\n\r\n"), None);
}

/// The first row of a header is the first of its rows, compact and folded
/// spellings included, and none where the message holds none before its body.
#[test]
fn the_first_row_is_the_first_of_every_row() {
    let raw = b"INVITE sip:b SIP/2.0\r\nv: SIP/2.0/UDP a;branch=z9hG4bK1\r\n ;rport\r\n\
        Via: SIP/2.0/UDP b\r\nRequire:\r\n\r\nSubject: body\r\n";
    for name in ["via", "Via", "require", "Subject", "To"] {
        let rows = super::header_rows_compact(raw, name);
        assert_eq!(super::first_row_compact(raw, name), rows.first().cloned(), "{name}");
    }
    assert_eq!(
        super::first_row_compact(raw, "Via").as_deref(),
        Some("SIP/2.0/UDP a;branch=z9hG4bK1 ;rport")
    );
    assert!(super::has_header(raw, "Require") && !super::has_header(raw, "Subject"));
}
