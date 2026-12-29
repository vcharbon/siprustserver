use super::*;
use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement, KindStatement,
};
use call::header_update::HeaderUpdate;
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};

fn statement(kind: MessageKind, toward: Option<Face>, name: &str) -> KindStatement {
    KindStatement { kind, toward, headers: [(name.to_string(), HeaderUpdate::line("v"))].into() }
}

fn bye() -> MessageKind {
    MessageKind::Request(RequestKind::Method("BYE".into()))
}

fn invite_answers(statuses: Statuses) -> MessageKind {
    MessageKind::Response { to: RequestKind::Method("INVITE".into()), statuses }
}

fn names(set: &StatedHeaders) -> Vec<String> {
    set.by_kind.iter().flat_map(|k| k.headers.keys().cloned()).collect()
}

fn details(reports: &[BufferedObservabilityEffect]) -> Vec<String> {
    reports
        .iter()
        .map(|r| match r {
            BufferedObservabilityEffect::StatedTextSkipped { detail } => detail.clone(),
            other => panic!("not a stated-text skip: {other:?}"),
        })
        .collect()
}

fn listing(n: usize) -> Vec<KindStatement> {
    (0..n).map(|i| statement(bye(), None, &format!("X-{i}"))).collect()
}

#[test]
fn a_list_past_the_bound_keeps_its_first_entries_and_reports_the_rest_once() {
    let mut set = StatedHeaders { by_kind: listing(KINDS_MAX + 3), ..StatedHeaders::default() };
    let reports = details(&hold_stated(&mut set));
    let expected: Vec<String> = (0..KINDS_MAX).map(|i| format!("X-{i}")).collect();
    assert_eq!(names(&set), expected);
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with("stated header: 3 entries"), "{reports:?}");
    assert!(reports[0].contains(&format!("past the first {KINDS_MAX}")), "{reports:?}");
}

/// A class of 18, a code of 99, a response to an ACK, a `100` alone, an empty
/// statement, a dialog-creating INVITE toward the originator and an answer to
/// it toward an originated leg name no message that takes a statement; they
/// leave the bound to the entries that can apply.
#[test]
fn an_entry_applying_to_no_message_is_left_out_before_the_bound() {
    let to_ack =
        MessageKind::Response { to: RequestKind::Method("ACK".into()), statuses: Statuses::Finals };
    let creating = MessageKind::Request(RequestKind::DialogCreatingInvite);
    let creating_answered =
        MessageKind::Response { to: RequestKind::DialogCreatingInvite, statuses: Statuses::Finals };
    let mut by_kind = vec![
        statement(invite_answers(Statuses::Class(18)), None, "X-Class-18"),
        statement(invite_answers(Statuses::Code(99)), None, "X-Code-99"),
        statement(to_ack, None, "X-To-Ack"),
        statement(invite_answers(Statuses::Code(100)), None, "X-Trying"),
        KindStatement { kind: bye(), toward: None, headers: Default::default() },
        statement(creating.clone(), Some(Face::Originator), "X-Creating-To-Caller"),
        statement(creating_answered.clone(), Some(Face::Originated), "X-Answer-To-Callee"),
    ];
    by_kind.extend(listing(KINDS_MAX));
    by_kind.push(statement(creating, None, "X-Creating"));
    by_kind.push(statement(creating_answered, Some(Face::Originator), "X-Answer"));
    let mut set = StatedHeaders { by_kind, ..StatedHeaders::default() };
    let reports = details(&hold_stated(&mut set));
    let expected: Vec<String> = (0..KINDS_MAX).map(|i| format!("X-{i}")).collect();
    assert_eq!(names(&set), expected);
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(reports[0].starts_with("stated header: 7 entries"), "{reports:?}");
    assert!(reports[0].contains("naming no message"), "{reports:?}");
    assert!(reports[1].starts_with("stated header: 2 entries"), "{reports:?}");
}

/// A request of a method the stack never sends in a call or of another
/// spelling of one it sends, the responses to a CANCEL (the transaction
/// layer's) or to a method name that is no token, and a provisional to a BYE
/// name no message; the finals to a BYE, to a SUBSCRIBE and to a method of
/// any other spelling, which the stack answers itself, do.
#[test]
fn a_method_the_stack_never_sends_nor_answers_is_left_out_before_the_bound() {
    let method = |m: &str| MessageKind::Request(RequestKind::Method(m.into()));
    let answers =
        |m: &str, statuses| MessageKind::Response { to: RequestKind::Method(m.into()), statuses };
    let mut by_kind = vec![
        statement(method("bye"), None, "X-Lower-Case"),
        statement(method("SUBSCRIBE"), None, "X-Subscribe"),
        statement(answers("CANCEL", Statuses::Class(2)), None, "X-Cancel-Answer"),
        statement(answers("BYE", Statuses::Class(1)), None, "X-Bye-Provisional"),
        statement(answers("NO TOKEN", Statuses::Finals), None, "X-No-Token"),
        statement(answers("", Statuses::Finals), None, "X-No-Method"),
    ];
    by_kind.extend(listing(KINDS_MAX - 3));
    let answered = ["BYE", "SUBSCRIBE", "bye"];
    by_kind.extend(answered.map(|m| statement(answers(m, Statuses::Finals), None, m)));
    let mut set = StatedHeaders { by_kind, ..StatedHeaders::default() };
    let reports = details(&hold_stated(&mut set));
    let mut expected: Vec<String> = (0..KINDS_MAX - 3).map(|i| format!("X-{i}")).collect();
    expected.extend(answered.map(String::from));
    assert_eq!(names(&set), expected);
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with("stated header: 6 entries"), "{reports:?}");
}

/// Statements of headers no stamp restates (a capability advertisement, a
/// header the stack binds) are left out before the bound, so a free header
/// stated after them stands; a statement naming one free header beside them
/// keeps that one, the other named by a report of its own.
#[test]
fn a_statement_of_no_header_the_stamp_restates_is_left_out_before_the_bound() {
    let mut by_kind: Vec<KindStatement> = (0..KINDS_MAX)
        .map(|n| statement(bye(), None, if n % 2 == 0 { "Supported" } else { "Call-ID" }))
        .collect();
    let mut mixed = statement(bye(), None, "X-Mixed");
    mixed.headers.insert("Accept".into(), HeaderUpdate::line("text/plain"));
    by_kind.push(mixed.clone());
    by_kind.push(statement(bye(), None, "X-Free"));
    let mut set = StatedHeaders { by_kind, ..StatedHeaders::default() };
    let reports = details(&hold_stated(&mut set));
    let kept = [statement(bye(), None, "X-Mixed"), statement(bye(), None, "X-Free")];
    assert_eq!(set.by_kind, kept);
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(reports[0].starts_with(&format!("stated header: {KINDS_MAX} entries")), "{reports:?}");
    assert!(reports[0].contains("naming no message"), "{reports:?}");
    assert!(reports[1].starts_with("stated header: Accept "), "{reports:?}");
}

/// A header no stamp restates, whichever scopes, legs and spellings state it,
/// leaves every set and is named once; folding what is held again reports
/// nothing.
#[test]
fn a_header_no_stamp_restates_leaves_every_scope_and_is_named_once() {
    let stating = |names: &[&str]| -> call::header_update::SipHeaderUpdates {
        names.iter().map(|n| (n.to_string(), HeaderUpdate::line("v"))).collect()
    };
    let leg = StatedHeaders {
        every_message: stating(&["REQUIRE", "X-Leg"]),
        launched_invite: stating(&["k"]),
        ..StatedHeaders::default()
    };
    let mut set = StatedHeaders {
        every_message: stating(&["Require", "X-Every"]),
        launched_invite: stating(&["Supported", "X-Launched"]),
        originator_finals: stating(&["Allow", "Reason"]),
        legs: [("b-1".to_string(), leg)].into(),
        ..StatedHeaders::default()
    };
    let reports = details(&hold_stated(&mut set));
    assert_eq!(set.every_message, stating(&["X-Every"]));
    assert_eq!(set.launched_invite, stating(&["X-Launched"]));
    assert_eq!(set.originator_finals, stating(&["Reason"]));
    assert_eq!(set.legs["b-1"].every_message, stating(&["X-Leg"]));
    assert!(set.legs["b-1"].launched_invite.is_empty());
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with("stated header: Allow, Require, Supported "), "{reports:?}");
    assert_eq!(details(&hold_stated(&mut set)), Vec::<String>::new());
}

/// An advertisement a decision adds to the finals yields to the line a final
/// carries: it stays in the call and is no statement left out.
#[test]
fn an_advertisement_added_to_the_finals_is_not_reported() {
    let adds = [("Allow".to_string(), HeaderUpdate::Add(vec!["INVITE".into()]))];
    let stated = StatedHeaders { originator_finals: adds.into(), ..StatedHeaders::default() };
    let mut set = stated.clone();
    assert_eq!(details(&hold_stated(&mut set)), Vec::<String>::new());
    assert_eq!(set, stated);
}

/// Advertisements for a request other than an INVITE leave the bound to the
/// ones after them: no declaration is stated on such a request.
#[test]
fn an_advertisement_for_a_request_other_than_an_invite_leaves_the_bound_to_the_rest() {
    let update = MessageKind::Request(RequestKind::Method("UPDATE".into()));
    let mut by_kind: Vec<KindAdvertisement> =
        (0..KINDS_MAX).map(|_| advertising(update.clone(), Face::Originated)).collect();
    let kept = vec![
        advertising(MessageKind::Request(RequestKind::ReInvite), Face::Originated),
        advertising(invite_answers(Statuses::Class(2)), Face::Originator),
    ];
    by_kind.extend(kept.iter().cloned());
    let mut features = crate::decision::default_platform_features();
    features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind,
    });
    let reports = details(&hold(&mut features));
    assert_eq!(features.advertise_capabilities.map(|a| a.by_kind), Some(kept));
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with(&format!("advertisement: {KINDS_MAX} entries")), "{reports:?}");
}

#[test]
fn the_sets_a_set_holds_are_held_too() {
    let leg = StatedHeaders { by_kind: listing(KINDS_MAX + 1), ..StatedHeaders::default() };
    let reverted = StatedHeaders { by_kind: listing(KINDS_MAX + 2), ..StatedHeaders::default() };
    let mut root = StatedHeaders {
        by_kind: listing(KINDS_MAX),
        legs: [("b-1".to_string(), leg)].into(),
        reverts_to: Some(Box::new(reverted)),
        ..StatedHeaders::default()
    };
    let reports = details(&hold_stated(&mut root));
    assert_eq!(root.by_kind.len(), KINDS_MAX);
    assert_eq!(root.legs["b-1"].by_kind.len(), KINDS_MAX);
    assert_eq!(root.reverts_to.as_ref().map(|r| r.by_kind.len()), Some(KINDS_MAX));
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with("stated header: 3 entries"), "{reports:?}");
}

fn advertising(kind: MessageKind, toward: Face) -> KindAdvertisement {
    let set =
        AdvertisedCapabilities { allow: None, supported: Some(vec!["path".into()]), accept: None };
    KindAdvertisement { kind, toward, set }
}

/// An advertisement is read on the INVITEs the stack mints or relays and on
/// the 2xx to an INVITE: a provisional, a failure, a request or a response
/// of another method, a dialog-creating INVITE toward the originator, an
/// answer to it toward an originated leg and a set stating no half name no
/// message it is read on.
#[test]
fn an_advertisement_naming_no_message_it_is_read_on_is_left_out() {
    let reinvite = MessageKind::Request(RequestKind::ReInvite);
    let creating = MessageKind::Request(RequestKind::DialogCreatingInvite);
    let reinvite_finals =
        MessageKind::Response { to: RequestKind::ReInvite, statuses: Statuses::Finals };
    let creating_answered = MessageKind::Response {
        to: RequestKind::DialogCreatingInvite,
        statuses: Statuses::Class(2),
    };
    let answered = |method: &str| MessageKind::Response {
        to: RequestKind::Method(method.into()),
        statuses: Statuses::Class(2),
    };
    let method = |m: &str| MessageKind::Request(RequestKind::Method(m.into()));
    let kept = vec![
        advertising(invite_answers(Statuses::Code(200)), Face::Originator),
        advertising(reinvite, Face::Originator),
        advertising(creating.clone(), Face::Originated),
        advertising(method("INVITE"), Face::Originator),
        advertising(reinvite_finals, Face::Originated),
        advertising(creating_answered.clone(), Face::Originator),
    ];
    let mut by_kind = vec![
        advertising(invite_answers(Statuses::Class(1)), Face::Originator),
        advertising(invite_answers(Statuses::Code(486)), Face::Originator),
        advertising(answered("BYE"), Face::Originator),
        advertising(answered("OPTIONS"), Face::Originator),
        advertising(creating_answered, Face::Originated),
        advertising(creating, Face::Originator),
        advertising(method("UPDATE"), Face::Originated),
        advertising(method("BYE"), Face::Originator),
        advertising(method("invite"), Face::Originated),
        advertising(method("ACK"), Face::Originated),
        KindAdvertisement {
            kind: invite_answers(Statuses::Class(2)),
            toward: Face::Originator,
            set: AdvertisedCapabilities::default(),
        },
    ];
    by_kind.extend(kept.iter().cloned());
    let mut features = crate::decision::default_platform_features();
    features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind,
    });
    let reports = details(&hold(&mut features));
    assert_eq!(features.advertise_capabilities.map(|a| a.by_kind), Some(kept));
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with("advertisement: 11 entries"), "{reports:?}");
}

/// A face's declared set or a kind's naming a method the stack refuses or an
/// option tag it withholds is left out, before the bound, and reported once;
/// a set naming only what the stack serves stays.
#[test]
fn declared_capabilities_naming_what_the_stack_does_not_serve_are_left_out() {
    let set = |allow: &[&str], supported: &[&str]| AdvertisedCapabilities {
        allow: Some(allow.iter().map(|m| m.to_string()).collect()),
        supported: Some(supported.iter().map(|t| t.to_string()).collect()),
        accept: None,
    };
    let served = set(&["INVITE", "ACK", "BYE", "MESSAGE"], &["timer"]);
    let refusing = set(&["INVITE", "SUBSCRIBE"], &["timer"]);
    let withholding = set(&["INVITE"], &["Replaces"]);
    let kind = |set: AdvertisedCapabilities| KindAdvertisement {
        kind: invite_answers(Statuses::Class(2)),
        toward: Face::Originator,
        set,
    };
    let mut features = crate::decision::default_platform_features();
    features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(refusing.clone()),
        toward_originated: Some(served.clone()),
        by_kind: vec![kind(withholding), kind(served.clone()), kind(refusing)],
    });
    let reports = details(&hold(&mut features));
    assert_eq!(
        features.advertise_capabilities,
        Some(AdvertiseCapabilitiesFeature {
            toward_originator: None,
            toward_originated: Some(served.clone()),
            by_kind: vec![kind(served)],
        })
    );
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].starts_with("advertisement: 3 entries naming a method"), "{reports:?}");
}

#[test]
fn features_holding_only_what_applies_report_nothing() {
    let mut features = crate::decision::default_platform_features();
    features.stated_headers =
        Some(StatedHeaders { by_kind: listing(KINDS_MAX), ..StatedHeaders::default() });
    features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind: vec![advertising(invite_answers(Statuses::Finals), Face::Originator)],
    });
    let before = features.clone();
    assert!(hold(&mut features).is_empty());
    assert_eq!(features, before);
}
