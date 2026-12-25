use super::super::testkit::*;
use super::*;

/// A census reports a rule with no hits as zero rather than omitting it,
/// and merging two sweeps adds up.
#[test]
fn a_census_reports_every_rule_and_merges() {
    let clean = doc_of(vec![
        dg(1_000, A, B, request("INVITE", 1, "m1", "fa", None)),
        dg(4_000, B, A, response(200, "OK", 1, "INVITE", "m1", "fa", Some("tb"))),
        dg(4_500, A, B, request("ACK", 1, "m1", "fa", Some("tb"))),
    ]);
    let dirty = doc_of(vec![
        dg(1_000, A, B, request("INVITE", 1, "m2", "fa", None)),
        dg(4_000, A, B, request("CANCEL", 1, "m2", "fa", None)),
        dg(5_000, B, A, response(200, "OK", 1, "INVITE", "m2", "fa", Some("tb"))),
        dg(5_500, A, B, request("ACK", 1, "m2", "fa", Some("tb"))),
    ]);

    let mut first = Census::new();
    first.absorb("a.json", "cap-a", &clean);
    assert_eq!(first.rules["no-200-after-cancel"].hits, 0, "reported, not omitted");
    assert_eq!(
        first.rules["unacked-reliable-provisional"].hits, 0,
        "a rule this corpus never fires is still a reported result"
    );
    assert_eq!(first.rules["no-ack-to-dialog-creating-2xx"].hits, 0);

    let mut second = Census::new();
    second.absorb("b.json", "cap-b", &dirty);
    second.fail("c.json", "not JSON".to_string());

    first.merge(second);
    first.sort();
    assert_eq!(first.documents, 2);
    let tally = &first.rules["no-200-after-cancel"];
    assert_eq!((tally.hits, tally.documents), (1, 1));
    assert_eq!(tally.by_role["undetermined"], 1, "a single-leg call attributes neither side");
    assert_eq!(tally.buckets["gap <10ms"], 1);
    let cancelled =
        first.hits.iter().find(|h| h.hit.rule == RfcRule::No200AfterCancel).expect("the hit");
    assert_eq!(cancelled.capture, "cap-b");
    assert_eq!(
        first.captures.iter().map(String::as_str).collect::<Vec<_>>(),
        ["cap-a", "cap-b"],
        "the merged census covers both captures"
    );
    assert_eq!(first.failures.len(), 1);
    assert!(first.summary().contains("no-200-after-cancel: 1 hit(s)"));
    assert!(first.summary().contains("unacked-reliable-provisional: 0 hit(s)"));
}

/// Three rules in one document are tallied apart and all reach the report.
#[test]
fn every_rule_in_one_document_is_tallied_separately() {
    let both = doc_of(vec![
        // The PRACK rule's shape: 100rel offered, a reliable 180 taken,
        // never PRACKed, and the dialog lives on for seconds.
        dg(1_000_000, A, B, request_hdr("INVITE", 1, "x1", "fa", None, "Supported: 100rel\r\n")),
        dg(
            1_200_000,
            B,
            A,
            response_hdr(
                180,
                "Ringing",
                1,
                "INVITE",
                "x1",
                "fa",
                Some("tb"),
                "Require: 100rel\r\nRSeq: 1\r\n",
            ),
        ),
        // The cancel rule's shape, on the same transaction.
        dg(9_000_000, A, B, request("CANCEL", 1, "x1", "fa", None)),
        dg(9_100_000, B, A, response(200, "OK", 1, "CANCEL", "x1", "fa", Some("tb"))),
        dg(9_200_000, B, A, response(200, "OK", 1, "INVITE", "x1", "fa", Some("tb"))),
        // The ACK rule's shape: nobody ever confirms that dialog, and the
        // far side gives up 32 s later exactly as RFC 3261 §13.3.1.4 says.
        dg(41_200_000, B, A, request("BYE", 9, "x1", "tb", Some("fa"))),
        dg(41_300_000, A, B, response(200, "OK", 9, "BYE", "x1", "tb", Some("fa"))),
    ]);
    let mut census = Census::new();
    census.absorb("both.json", "cap-both", &both);
    census.sort();
    assert_eq!(census.rules["no-200-after-cancel"].hits, 1);
    assert_eq!(census.rules["unacked-reliable-provisional"].hits, 1);
    assert_eq!(census.rules["unacked-reliable-provisional"].buckets["window <10s"], 1);
    assert_eq!(census.rules["no-ack-to-dialog-creating-2xx"].hits, 1);
    assert_eq!(census.rules["no-ack-to-dialog-creating-2xx"].buckets["torn down un-ACKed"], 1);
    let three: Vec<&LocatedHit> = census
        .hits
        .iter()
        .filter(|h| {
            [
                RfcRule::No200AfterCancel,
                RfcRule::UnackedReliableProvisional,
                RfcRule::NoAckToDialogCreating2xx,
            ]
            .contains(&h.hit.rule)
        })
        .collect();
    assert_eq!(three.len(), 3);
    let json = serde_json::to_value(three[2]).unwrap();
    assert_eq!(json["rule"], "unacked-reliable-provisional");
    assert_eq!(json["emitter"], A, "the UAC that owed the PRACK");
    assert_eq!(json["rseq"], 1);
    let ack = serde_json::to_value(three[1]).unwrap();
    assert_eq!(ack["rule"], "no-ack-to-dialog-creating-2xx");
    assert_eq!(ack["emitter"], A, "the UAC that owed the ACK");
    assert_eq!(ack["to_tag"], "tb");
    assert_eq!(ack["bye_by"], B);
}

/// Every rule runs: a census tallies a rule beyond the first ones the
/// vocabulary held, under its own token and
/// bucketed by its own measure, with the hit anchored on its message.
#[test]
fn every_rule_is_tallied_without_being_named() {
    let ok = response(200, "OK", 1, "INVITE", "r1", "fa", Some("tb"));
    let recomposed = response_hdr(200, "OK", 1, "INVITE", "r1", "fa", Some("tb"), "Server: x\r\n");
    let doc = doc_of(vec![
        dg(1_000_000, A, B, request("INVITE", 1, "r1", "fa", None)),
        dg(1_100_000, B, A, ok),
        dg(1_600_000, B, A, recomposed),
        dg(1_700_000, A, B, request("ACK", 1, "r1", "fa", Some("tb"))),
    ]);
    let mut census = Census::new();
    census.absorb("r.json", "cap-r", &doc);
    let tally = &census.rules["rung-byte-identical"];
    assert_eq!((tally.occasions, tally.decided, tally.hits), (1, 1, 1));
    assert_eq!(tally.buckets["2xx final"], 1);
    let rung = census
        .hits
        .iter()
        .find(|h| h.hit.rule == RfcRule::RungByteIdentical)
        .expect("the rung hit");
    let hit = serde_json::to_value(rung).unwrap();
    assert_eq!(hit["emitter"], B, "the UAS that re-composed its rung");
    assert_eq!(hit["region"], "head");
    assert_eq!(hit["anchor_msg"], 2, "anchored on the re-composed rung");
    assert!(census.summary().contains("rung-byte-identical: 1 hit(s)"));
    assert_eq!(census.rules.len(), RfcRule::active().count(), "every rule is a reported result");
}

/// A deactivated rule is not run: a UAS final under a To-tag its provisional
/// did not carry draws no hit and no tally, and the report names the rule
/// with why it is off.
#[test]
fn a_deactivated_rule_is_named_and_never_tallied() {
    let flipped = doc_of(vec![
        dg(1_000_000, A, B, request("INVITE", 1, "t1", "fa", None)),
        dg(1_100_000, B, A, response(180, "Ringing", 1, "INVITE", "t1", "fa", Some("tb"))),
        dg(1_600_000, B, A, response(486, "Busy Here", 1, "INVITE", "t1", "fa", Some("tc"))),
        dg(1_700_000, A, B, request("ACK", 1, "t1", "fa", Some("tc"))),
    ]);
    let mut census = Census::new();
    census.absorb("t.json", "cap-t", &flipped);
    let token = RfcRule::TagConsistency.token();
    assert!(!census.rules.contains_key(token), "no tally of a rule the census does not run");
    assert!(census.hits.iter().all(|h| h.hit.rule != RfcRule::TagConsistency));
    assert_eq!(
        census.deactivated.get(token).map(String::as_str),
        RfcRule::TagConsistency.deactivated()
    );
    let report = serde_json::to_value(&census).unwrap();
    assert!(report["deactivated"][token].is_string(), "the report states why it is off");
}

/// The set-aside tables sum across documents and across merged sweeps: a
/// reason's messages add up, and its captures count each capture once.
#[test]
fn the_set_aside_tables_sum_across_documents() {
    let with = |refused: &[(&str, u64)], header: &[(&str, u64)]| {
        let mut doc = doc_of(vec![dg(1_000, A, B, request("OPTIONS", 1, "s1", "fa", None))]);
        let table = |rows: &[(&str, u64)]| rows.iter().map(|&(k, n)| (k.to_string(), n)).collect();
        doc.flow_stats.parse_failed_by_reason = table(refused);
        doc.flow_stats.header_failed_by_reason = table(header);
        doc
    };
    let mut first = Census::new();
    first.absorb("a/1.json", "cap-a", &with(&[("no Contact", 2), ("repeat", 1)], &[]));
    first.absorb("a/2.json", "cap-a", &with(&[("no Contact", 3)], &[("Strict Diversion", 1)]));
    let mut second = Census::new();
    second.absorb("b/1.json", "cap-b", &with(&[("no Contact", 4)], &[("Strict Diversion", 2)]));
    first.merge(second);

    let row = |table: &BTreeMap<String, SetAsideTally>, key: &str| {
        let tally = &table[key];
        (tally.messages, tally.captures.iter().cloned().collect::<Vec<_>>())
    };
    assert_eq!(
        row(&first.parse_failed_by_reason, "no Contact"),
        (9, vec!["cap-a".to_string(), "cap-b".to_string()])
    );
    assert_eq!(row(&first.parse_failed_by_reason, "repeat"), (1, vec!["cap-a".to_string()]));
    assert_eq!(
        row(&first.header_failed_by_reason, "Strict Diversion"),
        (3, vec!["cap-a".to_string(), "cap-b".to_string()])
    );

    let report = serde_json::to_value(&first).unwrap();
    assert_eq!(report["parse_failed_by_reason"]["no Contact"]["messages"], 9);
    let summary = first.summary();
    assert!(summary.contains("set aside, refused: message(s), capture(s), reason\n"), "{summary}");
    assert!(summary.contains("  9 2 no Contact\n"), "{summary}");
    assert!(summary.contains("  3 2 Strict Diversion\n"), "{summary}");
}

/// A leg whose opening request was set aside is counted as judged on one
/// message only, summed across documents and stated in the summary; a census
/// with none states no key.
#[test]
fn legs_judged_on_one_message_are_counted() {
    let marked = || {
        let mut doc = doc_of(vec![dg(1_000, A, B, request("OPTIONS", 1, "s1", "fa", None))]);
        doc.legs[0].opening_request_set_aside = true;
        doc
    };
    let mut first = Census::new();
    first.absorb("a.json", "cap-a", &marked());
    let mut second = Census::new();
    second.absorb("b.json", "cap-b", &marked());
    second.absorb(
        "c.json",
        "cap-c",
        &doc_of(vec![dg(1_000, A, B, request("OPTIONS", 1, "s2", "fa", None))]),
    );
    let bare = serde_json::to_value(&second).unwrap();
    first.merge(second);

    assert_eq!(first.one_message_legs, 2);
    assert_eq!(serde_json::to_value(&first).unwrap()["one_message_legs"], 2);
    assert!(
        first.summary().contains("legs judged on one message only: 2\n"),
        "{}",
        first.summary()
    );
    assert_eq!(bare["one_message_legs"], 1);
    let clean = serde_json::to_value(Census::new()).unwrap();
    assert!(clean.get("one_message_legs").is_none());
}

/// A served BYE with no To tag (RFC 3261 §15.1.2) is its own bucket of the
/// unknown-dialog rule, apart from a request naming a dialog by both tags.
#[test]
fn a_bye_without_a_to_tag_is_bucketed_apart() {
    let served = |method: &str, to_tag: &str| {
        Evidence::UnknownDialogRequest(UnknownDialogRequest {
            unknown_dialog_msg: 0,
            unknown_dialog_hop: 0,
            unknown_dialog_ts_us: 0,
            method: method.to_string(),
            from_tag: "fa".to_string(),
            to_tag: to_tag.to_string(),
            answered_status: 200,
            own_cancel_msg: None,
        })
    };
    assert_eq!(bucket_of(&served("BYE", "")), "bye without a to tag served");
    assert_eq!(bucket_of(&served("BYE", "tb")), "in-dialog request for an unknown dialog");
    assert_eq!(bucket_of(&served("INFO", "")), "in-dialog request for an unknown dialog");
}
