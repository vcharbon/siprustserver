use super::*;

fn entry(from_lane: &str) -> RecordedSipEntry {
    RecordedSipEntry {
        from: "10.0.0.9:5070".parse().unwrap(),
        to: "10.0.0.1:5060".parse().unwrap(),
        raw: b"OPTIONS sip:x@h SIP/2.0\r\nMax-Forwards: 70\r\n\r\n".to_vec(),
        sent_ms: 0,
        received_ms: Some(1),
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: Some(from_lane.to_string()),
        to_lane: None,
        seq: 0,
    }
}

fn finding(rule: &str, offending: usize) -> RfcFinding {
    RfcFinding {
        rule: rule.into(),
        lane: "x".into(),
        detail: "d".into(),
        advisory: false,
        offending: Some(offending),
        charged: None,
        counterpart: None,
        at_ms: None,
    }
}

const RULE: &str = "cseq-in-dialog-order";

fn covered(
    w: &WaiverScope,
    f: &RfcFinding,
    entries: &[RecordedSipEntry],
    attr: &Attribution,
) -> bool {
    let party = finding_party(f, entries, attr);
    covers(w, f, party.as_deref(), offending_entry(f, entries), attr, None)
}

/// `entry` carrying `raw` as its message.
fn entry_of(from_lane: &str, raw: &str) -> RecordedSipEntry {
    RecordedSipEntry { raw: raw.as_bytes().to_vec(), ..entry(from_lane) }
}

/// A method-scoped waiver covers a finding only where its offending message
/// is a request of that method or a response to one; a finding on another
/// method, or naming no offending message, stays gated.
#[test]
fn a_method_scoped_waiver_covers_its_method_alone() {
    let entries = vec![
        entry_of("10.0.0.1:5060#alice", "INVITE sip:b@h SIP/2.0\r\nCSeq: 2 INVITE\r\n\r\n"),
        entry_of("10.0.0.1:5060#alice", "BYE sip:b@h SIP/2.0\r\nCSeq: 3 BYE\r\n\r\n"),
        entry_of("10.0.0.1:5060#alice", "SIP/2.0 200 OK\r\nCSeq: 2 INVITE\r\n\r\n"),
    ];
    let attr = Attribution::SubLane;
    let w = WaiverScope::rule(RULE, "a re-emitted INVITE").on_party("alice").on_method("INVITE");
    assert!(covered(&w, &finding(RULE, 1), &entries, &attr), "the INVITE's own finding");
    assert!(covered(&w, &finding(RULE, 3), &entries, &attr), "a response to an INVITE");
    assert!(!covered(&w, &finding(RULE, 2), &entries, &attr), "never the BYE's");
    let unanchored = RfcFinding { offending: None, ..finding(RULE, 1) };
    assert!(!covered(&w, &unanchored, &entries, &attr), "nor one naming no message");
}

/// ADR-0024 §6 load-lane specific: sub-lane party attribution. Two logical
/// legs share ONE mux socket; a party-scoped waiver covers ONLY the leg it
/// names, never its co-socketed sibling — because attribution resolves the
/// `ip:port#name` sub-lane key, not the addr.
#[test]
fn sublane_party_scope_isolates_co_socketed_siblings() {
    let entries = vec![entry("10.0.0.9:5070#bob"), entry("10.0.0.9:5070#bob2")];
    let bob = finding(RULE, 1); // offending = entry #1 (bob)
    let bob2 = finding(RULE, 2); // offending = entry #2 (bob2, same socket)
    let w = WaiverScope::rule(RULE, "only bob").on_party("bob");
    let attr = Attribution::SubLane;
    assert!(covered(&w, &bob, &entries, &attr), "covers bob's finding");
    assert!(
        !covered(&w, &bob2, &entries, &attr),
        "does NOT cover the co-socketed sibling bob2's finding",
    );
}

/// The plain addr→first-name map (the functional attribution) would
/// mis-attribute BOTH co-socketed legs to the first bind — the exact hazard
/// the load lane's sub-lane resolution avoids.
#[test]
fn addr_map_mis_attributes_co_socketed_legs() {
    let entries = vec![entry("10.0.0.9:5070#bob"), entry("10.0.0.9:5070#bob2")];
    let mut map = HashMap::new();
    map.insert("10.0.0.9:5070".parse().unwrap(), "bob".to_string());
    let attr = Attribution::AddrNames { names: &map, sut: &HashSet::new() };
    let w = WaiverScope::rule(RULE, "bob").on_party("bob");
    assert!(covered(&w, &finding(RULE, 1), &entries, &attr));
    assert!(
        covered(&w, &finding(RULE, 2), &entries, &attr),
        "addr map wrongly covers the sibling (both resolve to the first bind)",
    );
}

/// A party-scoped waiver on a DIFFERENT party (a SUT lane, an unnamed key)
/// never covers — the finding stays gated.
#[test]
fn sublane_party_scope_gates_other_parties() {
    let entries = vec![entry("10.0.0.9:5070#bob")];
    let attr = Attribution::SubLane;
    assert!(!covered(
        &WaiverScope::rule(RULE, "proxy").on_party("proxy"),
        &finding(RULE, 1),
        &entries,
        &attr,
    ));
}

/// An omission is charged to the party that OWED the missing message, not
/// to the sender of the message it is anchored on: a waiver naming the
/// owing party covers it, one naming the anchor's sender does not.
#[test]
fn an_omission_is_attributed_to_the_party_that_owed_it() {
    let entries = vec![entry("10.0.0.9:5070")]; // the anchor: the B2BUA's provisional
    let mut map = HashMap::new();
    map.insert("10.0.0.9:5070".parse().unwrap(), "b2bua".to_string());
    map.insert("10.0.0.1:5060".parse().unwrap(), "alice".to_string());
    let attr = Attribution::AddrNames { names: &map, sut: &HashSet::new() };
    let owed = RfcFinding { charged: Some("10.0.0.1:5060".into()), ..finding(RULE, 1) };
    let alice = WaiverScope::rule(RULE, "alice never PRACKs").on_party("alice");
    let b2bua = WaiverScope::rule(RULE, "wrong party").on_party("b2bua");
    assert!(covered(&alice, &owed, &entries, &attr), "the owing party's waiver covers it");
    assert!(!covered(&b2bua, &owed, &entries, &attr), "the anchor's sender owed nothing");
}

/// A rule judged at the taker charges the sender by the bare source
/// address it saw: on the load lane that address resolves through the
/// offending entry's sub-lane at either end, so the sender's waiver
/// covers it, an omission owed by the entry's taker is the taker's, and a
/// co-socketed sibling's waiver covers neither.
#[test]
fn sublane_bare_charged_address_resolves_through_the_offending_entry() {
    let mut to_bob = entry("10.0.0.1:5060#alice");
    to_bob.to_lane = Some("10.0.0.9:5070#bob".into());
    let mut from_bob2 = entry("10.0.0.9:5070#bob2");
    from_bob2.to_lane = Some("10.0.0.1:5060#alice".into());
    let entries = vec![to_bob, from_bob2];
    let attr = Attribution::SubLane;
    let by_sender = RfcFinding { charged: Some("10.0.0.1:5060".into()), ..finding(RULE, 1) };
    let by_taker = RfcFinding { charged: Some("10.0.0.9:5070".into()), ..finding(RULE, 1) };
    let by_bob2 = RfcFinding { charged: Some("10.0.0.9:5070".into()), ..finding(RULE, 2) };
    let alice = WaiverScope::rule(RULE, "alice").on_party("alice");
    let bob = WaiverScope::rule(RULE, "bob").on_party("bob");
    let bob2 = WaiverScope::rule(RULE, "bob2").on_party("bob2");
    assert!(covered(&alice, &by_sender, &entries, &attr), "the sender's waiver covers it");
    assert!(!covered(&bob, &by_sender, &entries, &attr), "the taker owed nothing");
    assert!(covered(&bob, &by_taker, &entries, &attr), "the owing taker's waiver covers it");
    assert!(!covered(&bob2, &by_taker, &entries, &attr), "a co-socketed sibling never does");
    assert!(covered(&bob2, &by_bob2, &entries, &attr), "the sibling's own entry is its own");
    assert!(!covered(&bob, &by_bob2, &entries, &attr), "and never bob's");
}

/// Two legs on one socket talking to each other: a bare charged address
/// names both ends of the offending entry, so it resolves to no party and
/// no party-scoped waiver covers the finding.
#[test]
fn sublane_bare_charged_address_naming_both_ends_stays_gated() {
    let mut ok = entry("127.0.0.1:5060#bob"); // bob's 200, alice never ACKs it
    ok.to_lane = Some("127.0.0.1:5060#alice".into());
    let entries = vec![ok];
    let attr = Attribution::SubLane;
    let unacked = RfcFinding { charged: Some("127.0.0.1:5060".into()), ..finding(RULE, 1) };
    let alice = WaiverScope::rule(RULE, "alice").on_party("alice");
    let bob = WaiverScope::rule(RULE, "bob").on_party("bob");
    assert!(!covered(&bob, &unacked, &entries, &attr), "the sender is not the charged party");
    assert!(!covered(&alice, &unacked, &entries, &attr), "nor is it known to be the taker");
}

/// A rule-only waiver covers by rule alone (a plain rule-name filter)
/// regardless of attribution.
#[test]
fn rule_only_covers_by_rule_regardless_of_party() {
    let entries = vec![entry("10.0.0.9:5070#bob")];
    let attr = Attribution::SubLane;
    assert!(covered(&WaiverScope::rule(RULE, "coarse"), &finding(RULE, 1), &entries, &attr,));
    // A different rule is never covered.
    assert!(!covered(
        &WaiverScope::rule("rfc3261.other", "coarse"),
        &finding(RULE, 1),
        &entries,
        &attr,
    ));
}

/// A party-less waiver covers a simulated party's finding, never one
/// charged to a lane the harness bound as SUT nor an unattributed one; a
/// waiver naming the SUT lane covers the SUT's.
#[test]
fn a_party_less_waiver_never_covers_the_sut() {
    let entries = vec![entry("10.0.0.9:5070"), entry("10.0.0.1:5060")];
    let mut map = HashMap::new();
    map.insert("10.0.0.9:5070".parse().unwrap(), "sut".to_string());
    map.insert("10.0.0.1:5060".parse().unwrap(), "alice".to_string());
    let sut = HashSet::from(["sut".to_string()]);
    let attr = Attribution::AddrNames { names: &map, sut: &sut };
    let coarse = WaiverScope::rule(RULE, "coarse");
    let by_sut = finding(RULE, 1);
    let by_alice = finding(RULE, 2);
    let unattributed = RfcFinding { offending: None, ..finding(RULE, 1) };
    assert!(covered(&coarse, &by_alice, &entries, &attr), "a simulated party's finding");
    assert!(!covered(&coarse, &by_sut, &entries, &attr), "never the SUT's");
    assert!(!covered(&coarse, &unattributed, &entries, &attr), "nor an unattributed one");
    let named = WaiverScope::rule(RULE, "accepted").on_party("sut");
    assert!(covered(&named, &by_sut, &entries, &attr), "a waiver naming the SUT covers it");
}

/// The waived SUT findings are counted per rule; a waived simulated
/// party's finding is not.
#[test]
fn waived_sut_findings_are_counted_per_rule() {
    let entries = vec![entry("10.0.0.9:5070"), entry("10.0.0.1:5060")];
    let mut map = HashMap::new();
    map.insert("10.0.0.9:5070".parse().unwrap(), "sut".to_string());
    map.insert("10.0.0.1:5060".parse().unwrap(), "alice".to_string());
    let sut = HashSet::from(["sut".to_string()]);
    let attr = Attribution::AddrNames { names: &map, sut: &sut };
    let waivers = [
        WaiverState::new(WaiverScope::rule(RULE, "accepted").on_party("sut")),
        WaiverState::new(WaiverScope::rule(RULE, "alice")),
    ];
    let findings = [finding(RULE, 1), finding(RULE, 1), finding(RULE, 2)];
    let out = waive(&findings, &[], &entries, &waivers, &attr);
    assert!(out.gating.is_empty(), "every finding is waived");
    assert_eq!(out.simulated, BTreeMap::from([(RULE.to_string(), 1)]));
    assert_eq!(out.sut, BTreeMap::from([(RULE.to_string(), 2)]));
}

/// A media finding of `rule` charged to the element at `charged`, no
/// message.
fn media_finding(rule: &str, charged: &str) -> RfcFinding {
    RfcFinding { offending: None, charged: Some(charged.into()), ..finding(rule, 1) }
}

/// A waiver narrowed to a kind and a stream covers the media findings of
/// that kind on that stream alone: the same rule and party on another
/// stream, of another kind, and a finding of no media shape stay gated.
#[test]
fn a_waiver_of_a_media_kind_and_stream_covers_that_flow_alone() {
    let mut map = HashMap::new();
    map.insert("203.0.113.1:30002".parse().unwrap(), "relay".to_string());
    let sut = HashSet::from(["relay".to_string()]);
    let rule = "media-pass-through";
    let narrowed = WaiverScope::rule(rule, "one stream").on_party("relay");
    let waivers =
        [WaiverState::new(narrowed.of_kind("not-forwarded").on_stream(0x1234).conditional())];
    let found = vec![media_finding(rule, "203.0.113.1:30002"); 4];
    let shape = |kind, ssrc| MediaShape {
        kind,
        ssrc: Some(ssrc),
        arrived_until_ms: None,
        seen_at_ms: None,
    };
    let shapes =
        [shape("not-forwarded", 0x1234), shape("not-forwarded", 0x5678), shape("released", 0x1234)];
    let out = apply_media_waivers(&found, &shapes, &waivers, &map, &sut);
    assert_eq!(out.gating.len(), 3, "another stream, another kind, no shape: gated");
    assert_eq!(out.sut, BTreeMap::from([(rule.to_string(), 1)]), "the named flow waived");
    let sip = apply_waivers(&found[..1], &[], &waivers, &map, &sut);
    assert_eq!(sip.gating.len(), 1, "a narrowed waiver covers no finding of no media shape");
}

/// A cut waiver covers a cut whose last packet reached the element by its
/// bound, inclusive, and not one that reached it a millisecond after; a
/// waiver naming no kind covers neither of the measure's shapes.
#[test]
fn a_cut_waiver_covers_the_cut_arrived_by_its_bound_and_nothing_after() {
    let mut map = HashMap::new();
    map.insert("203.0.113.1:30002".parse().unwrap(), "relay".to_string());
    let sut = HashSet::from(["relay".to_string()]);
    let rule = "media-pass-through";
    let cut = |at| MediaShape {
        kind: CUT_AT_START,
        ssrc: Some(0x1234),
        arrived_until_ms: Some(at),
        seen_at_ms: None,
    };
    let found = vec![media_finding(rule, "203.0.113.1:30002"); 2];
    let bounded = WaiverScope::rule(rule, "withheld until the answer").on_party("relay");
    let waivers = [WaiverState::new(bounded.cut_until(1000).on_stream(0x1234))];
    let out = apply_media_waivers(&found, &[cut(1000), cut(1001)], &waivers, &map, &sut);
    assert_eq!(out.gating.len(), 1, "the cut arrived after the bound stays");
    let middle = MediaShape {
        kind: LOST_IN_MIDDLE,
        ssrc: Some(0x1234),
        arrived_until_ms: None,
        seen_at_ms: None,
    };
    let any = [WaiverState::new(WaiverScope::rule(rule, "any").on_party("relay").conditional())];
    let out = apply_media_waivers(&found, &[cut(0), middle], &any, &map, &sut);
    assert_eq!(out.gating.len(), 2, "a waiver naming no kind covers no figure of the measure");
}

/// A cut at the start is never waived without its bound.
#[test]
#[should_panic(expected = "WaiverScope::cut_until_answered")]
fn a_cut_waiver_without_its_bound_cannot_be_written() {
    let _ = WaiverScope::rule("media-pass-through", "unbounded").of_kind(CUT_AT_START);
}

/// A cut waiver naming a transaction whose bound the harness has not
/// derived covers no cut, whenever its packets reached the element.
#[test]
fn a_cut_waiver_whose_bound_is_not_derived_covers_no_cut() {
    let mut map = HashMap::new();
    map.insert("203.0.113.1:30002".parse().unwrap(), "relay".to_string());
    let sut = HashSet::from(["relay".to_string()]);
    let rule = "media-pass-through";
    let cut = MediaShape {
        kind: CUT_AT_START,
        ssrc: Some(0x1234),
        arrived_until_ms: Some(0),
        seen_at_ms: None,
    };
    let opening = Transaction::new("b-leg", 1, "INVITE");
    let named = WaiverScope::rule(rule, "withheld until the answer").on_party("relay");
    let waivers = [WaiverState::new(named.cut_until_answered(opening).on_stream(0x1234))];
    let found = [media_finding(rule, "203.0.113.1:30002")];
    let out = apply_media_waivers(&found, &[cut], &waivers, &map, &sut);
    assert_eq!(out.gating.len(), 1, "no bound, no cut covered");
}

/// The harness derives a cut waiver's bound as it registers it, and
/// refuses one whose transaction no final response answers yet.
#[test]
#[should_panic(expected = "no final response reaching the system under test answers yet")]
fn a_cut_waiver_given_before_its_answer_is_refused() {
    let opening = Transaction::new("b-leg", 1, "INVITE");
    let named = WaiverScope::rule("media-pass-through", "withheld until the answer");
    let _ = named.cut_until_answered(opening).bounded(&[], &HashSet::new());
}

/// The load lane records only its simulated legs: a finding charged to the
/// peer at an end of its offending entry with no recorded lane is the system
/// under test's, so an advisory rule that gates the SUT gates it, and a
/// party-less waiver never covers it; the same rule charged to a recorded
/// leg stays advisory.
#[test]
fn on_the_load_lane_the_unrecorded_peer_is_the_sut() {
    let sut = "10.0.0.9:5070";
    let mut from_sut = entry("unused");
    from_sut.from_lane = None;
    from_sut.to_lane = Some("10.0.0.1:5060#alice".into());
    let mut from_alice = entry("10.0.0.1:5060#alice");
    (from_alice.from, from_alice.to) = (from_alice.to, from_alice.from);
    from_alice.to_lane = None;
    let entries = vec![from_sut, from_alice];
    let attr = Attribution::SubLane;
    let rule = "answer-direction-matches-offer";
    assert!(sip_net_testkit::rfc_rule_gates_sut(rule));
    let advisory = |offending, charged: &str| RfcFinding {
        advisory: true,
        charged: Some(charged.into()),
        ..finding(rule, offending)
    };
    let by_sut = advisory(1, sut);
    let by_alice = advisory(2, "10.0.0.1:5060");
    let uncharged = RfcFinding { advisory: true, ..finding(rule, 1) };

    let out = waive(&[by_sut.clone(), by_alice, uncharged], &[], &entries, &[], &attr);
    assert_eq!(out.gating.len(), 2, "the SUT's findings gate, alice's stays advisory");
    assert!(!covered(&WaiverScope::rule(rule, "any"), &by_sut, &entries, &attr));
    let named = WaiverScope::rule(rule, "the SUT").on_party(UNRECORDED);
    assert!(covered(&named, &by_sut, &entries, &attr));
}

/// A waiver that starts at an instant covers what was first seen from then
/// on, and nothing seen before it.
#[test]
fn a_media_waiver_that_starts_covers_nothing_seen_before() {
    let mut map = HashMap::new();
    map.insert("203.0.113.1:30002".parse().unwrap(), "relay".to_string());
    let sut = HashSet::from(["relay".to_string()]);
    let rule = "media-sequence";
    let seen = |at| MediaShape {
        kind: "gap",
        ssrc: Some(0x1234),
        arrived_until_ms: None,
        seen_at_ms: Some(at),
    };
    let found =
        [media_finding(rule, "203.0.113.1:30002"), media_finding(rule, "203.0.113.1:30002")];
    let scope = WaiverScope::rule(rule, "the relay closes the side of a hold").on_party("relay");
    let waivers = [WaiverState::new(scope.of_kind("gap").seen_from(2_000))];
    let out = apply_media_waivers(&found, &[seen(1_999), seen(2_000)], &waivers, &map, &sut);
    assert_eq!((out.gating.len(), out.sut[rule]), (1, 1));
}
