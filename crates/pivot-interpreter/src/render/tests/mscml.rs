//! A frozen MSCML body's echo: each `<response>` a send emits answers a
//! request the leg received (RFC 5022 §10.2).

use super::*;

const MSCML: &str = "application/mediaservercontrol+xml";

/// An MSCML body as the wire frames it.
fn mscml_body(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><MediaServerControl version=\"1.0\">{inner}</MediaServerControl>"
    )
}

/// The leg's record after it received each of `requests` as an INFO.
fn received(requests: &[&str]) -> MscmlRequests {
    let mut record = MscmlRequests::default();
    for (cseq, inner) in requests.iter().enumerate() {
        let body = mscml_body(inner);
        let raw = format!(
            "INFO sip:ms@127.0.0.1:5070 SIP/2.0\r\nMax-Forwards: 70\r\n\
                 Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-{cseq}\r\n\
                 From: <sip:as@example.invalid>;tag=a1\r\n\
                 To: <sip:ms@example.invalid>;tag=b1\r\n\
                 Call-ID: call-b\r\n\
                 CSeq: {} INFO\r\n\
                 Content-Type: {MSCML}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
            cseq + 2,
            body.len()
        );
        let message = sip_message::CustomParser::new().parse(raw.as_bytes()).expect("parses");
        record.remember(&crate::gate::Inbound::of(&message));
    }
    record
}

/// The bytes a frozen MSCML resource holding `stored` emits after the leg
/// received `requests`, the record left as the send leaves it.
fn emitted(stored: &str, requests: &mut MscmlRequests) -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pivot-render-mscml-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("response.xml"), stored).unwrap();
    let body = Body::Resource(pivot_schema::body::ResourceBody {
        reference: "response.xml".into(),
        rewrite: vec![],
        mode: Some(pivot_schema::body::BodyMode::Frozen),
        content_type: Some(MSCML.into()),
        compare: None,
    });
    let mut echo = Echo::new(requests);
    let (bytes, ct) =
        load_body(&body, &dir, &Booking::new("127.0.0.1", 40000), "B", &mut echo).unwrap();
    let answered = echo.answered();
    requests.answer(&answered);
    assert_eq!(ct.as_deref(), Some(MSCML), "the stored type labels the body");
    std::fs::remove_dir_all(&dir).unwrap();
    String::from_utf8(bytes).expect("UTF-8")
}

/// RFC 5022 §10.2: the response echoes the id the request carried, live,
/// and no other byte of the recorded body changes.
#[test]
fn an_mscml_response_echoes_the_id_its_request_carried() {
    let mut requests =
        received(&[r#"<request><playcollect id="332985001" maxdigits="1"/></request>"#]);
    let stored = mscml_body(
        r#"<response playduration="11081" reason="timeout" request="playcollect" code="200" digits=""></response>"#,
    );
    assert_eq!(
        emitted(&stored, &mut requests),
        mscml_body(
            r#"<response id="332985001" playduration="11081" reason="timeout" request="playcollect" code="200" digits=""></response>"#
        )
    );
}

/// Two types in flight: the stop's own response and the stopped play's
/// each take their OWN request's id, never the last request's of any type.
#[test]
fn each_response_echoes_the_request_of_its_own_type() {
    let mut requests = received(&[
        r#"<request><play id="p-1"><prompt/></play></request>"#,
        r#"<request><stop id="s-1"/></request>"#,
    ]);
    assert_eq!(
        emitted(&mscml_body(r#"<response request="stop" code="200"/>"#), &mut requests),
        mscml_body(r#"<response id="s-1" request="stop" code="200"/>"#)
    );
    assert_eq!(
        emitted(
            &mscml_body(r#"<response request="play" code="200" reason="stopped"/>"#),
            &mut requests
        ),
        mscml_body(r#"<response id="p-1" request="play" code="200" reason="stopped"/>"#)
    );
}

/// The client sent no id this time: the id the capture's response held
/// names a request this run never made, so it goes.
#[test]
fn a_recorded_id_is_removed_where_the_live_request_carried_none() {
    let mut requests = received(&[r#"<request><play><prompt/></play></request>"#]);
    assert_eq!(
        emitted(
            &mscml_body(r#"<response request="play" id="captured-9" code="200"/>"#),
            &mut requests
        ),
        mscml_body(r#"<response request="play" code="200"/>"#)
    );
}

/// A response of a type this leg never received rides as recorded, its
/// recorded id included.
#[test]
fn a_response_of_a_type_never_received_rides_byte_for_byte() {
    let mut requests = received(&[r#"<request><play id="p-1"/></request>"#]);
    let stored = mscml_body(r#"<response request="playrecord" id="captured-3" code="200"/>"#);
    assert_eq!(emitted(&stored, &mut requests), stored);
    assert_eq!(emitted(&stored, &mut MscmlRequests::default()), stored);
}

/// RFC 5022 §6: the media server does not queue, so a second `play`
/// stops the first and each still draws its own response, oldest first —
/// the stopped play's response answers the play that carried no id, the
/// one that ends at EOF answers `final`.
#[test]
fn responses_of_one_type_answer_their_requests_oldest_first() {
    let mut requests = received(&[
        r#"<request><play><prompt/></play></request>"#,
        r#"<request><play id="final"><prompt/></play></request>"#,
    ]);
    assert_eq!(
        emitted(
            &mscml_body(
                r#"<response request="play" id="captured-1" code="200" reason="stopped"/>"#
            ),
            &mut requests
        ),
        mscml_body(r#"<response request="play" code="200" reason="stopped"/>"#),
        "the stopped play answers the older request, which carried no id"
    );
    assert_eq!(
        emitted(
            &mscml_body(r#"<response request="play" code="200" reason="eof"/>"#),
            &mut requests
        ),
        mscml_body(r#"<response id="final" request="play" code="200" reason="eof"/>"#),
        "the play that ran to its end answers the newer request"
    );
}

/// A response consumes the request it answers: once every request of a
/// type is answered, a further response of that type rides as recorded.
#[test]
fn a_response_consumes_the_request_it_answers() {
    let mut requests = received(&[r#"<request><play id="p-1"/></request>"#]);
    let response = mscml_body(r#"<response request="play" id="captured-3" code="200"/>"#);
    assert_eq!(
        emitted(&response, &mut requests),
        mscml_body(r#"<response request="play" id="p-1" code="200"/>"#)
    );
    assert_eq!(emitted(&response, &mut requests), response, "no request is left to answer");
}

/// Only a `<response>` echoes: a notification and a request a replayed
/// party sends ride as recorded, whatever ids they hold.
#[test]
fn an_mscml_body_that_is_no_response_is_untouched() {
    let mut requests = received(&[r#"<request><play id="p-1"/></request>"#]);
    let notification =
        mscml_body(r#"<notification><keypress digit="1" request="play" id="n-1"/></notification>"#);
    assert_eq!(emitted(&notification, &mut requests), notification);
    let request = mscml_body(r#"<request><play id="mine"/></request>"#);
    assert_eq!(emitted(&request, &mut requests), request);
    assert_eq!(
        emitted(&mscml_body(r#"<response request="play" code="200"/>"#), &mut requests),
        mscml_body(r#"<response id="p-1" request="play" code="200"/>"#),
        "neither answered the play"
    );
}

/// A response a replayed party SENDS is not one it received: the record is
/// built from requests alone.
#[test]
fn only_a_received_request_is_remembered() {
    let body = mscml_body(r#"<request><play id="p-1"/></request>"#);
    let raw = format!(
        "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-1\r\n\
             From: <sip:as@example.invalid>;tag=a1\r\n\
             To: <sip:ms@example.invalid>;tag=b1\r\n\
             Call-ID: call-b\r\n\
             CSeq: 2 INFO\r\n\
             Content-Type: {MSCML}\r\n\
             Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let message = sip_message::CustomParser::new().parse(raw.as_bytes()).expect("parses");
    let mut record = MscmlRequests::default();
    record.remember(&crate::gate::Inbound::of(&message));
    assert_eq!(record, MscmlRequests::default());
}

/// The echo reaches an MSCML part of a multipart body too, and only it.
#[test]
fn an_mscml_response_part_echoes_and_its_siblings_ride_as_stored() {
    let dir = std::env::temp_dir().join(format!("pivot-render-mscml-mp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stored = mscml_body(r#"<response request="play" code="200"/>"#);
    std::fs::write(dir.join("response.xml"), &stored).unwrap();
    std::fs::write(dir.join("other.xml"), &stored).unwrap();
    let part = |reference: &str, content_type: &str| pivot_schema::body::Part {
        content_type: content_type.into(),
        reference: reference.into(),
        rewrite: vec![],
        mode: Some(pivot_schema::body::BodyMode::Frozen),
        compare: None,
        content_id: None,
        headers: vec![],
        cid_linked: vec![],
    };
    let body = Body::Multipart(pivot_schema::body::MultipartBody {
        multipart: pivot_schema::body::Multipart {
            content_type: "multipart/mixed".into(),
            parts: vec![part("response.xml", MSCML), part("other.xml", "application/xml")],
        },
    });
    let requests = received(&[r#"<request><play id="p-1"/></request>"#]);
    let (bytes, _) =
        load_body(&body, &dir, &Booking::new("127.0.0.1", 40000), "B", &mut Echo::new(&requests))
            .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let echoed = mscml_body(r#"<response id="p-1" request="play" code="200"/>"#);
    assert_eq!(text.matches(&echoed).count(), 1, "the MSCML part echoes:\n{text}");
    assert_eq!(text.matches(&stored).count(), 1, "the other part rides as stored:\n{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Two MSCML responses of one type in one body answer two requests, in
/// order, never one twice.
#[test]
fn two_response_parts_of_one_type_answer_two_requests() {
    let dir = std::env::temp_dir().join(format!("pivot-render-mscml-mp2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("first.xml"), mscml_body(r#"<response request="play" n="1"/>"#))
        .unwrap();
    std::fs::write(dir.join("second.xml"), mscml_body(r#"<response request="play" n="2"/>"#))
        .unwrap();
    let part = |reference: &str| pivot_schema::body::Part {
        content_type: MSCML.into(),
        reference: reference.into(),
        rewrite: vec![],
        mode: Some(pivot_schema::body::BodyMode::Frozen),
        compare: None,
        content_id: None,
        headers: vec![],
        cid_linked: vec![],
    };
    let body = Body::Multipart(pivot_schema::body::MultipartBody {
        multipart: pivot_schema::body::Multipart {
            content_type: "multipart/mixed".into(),
            parts: vec![part("first.xml"), part("second.xml")],
        },
    });
    let requests = received(&[
        r#"<request><play id="p-1"/></request>"#,
        r#"<request><play id="p-2"/></request>"#,
    ]);
    let (bytes, _) =
        load_body(&body, &dir, &Booking::new("127.0.0.1", 40000), "B", &mut Echo::new(&requests))
            .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains(r#"<response id="p-1" request="play" n="1"/>"#), "{text}");
    assert!(text.contains(r#"<response id="p-2" request="play" n="2"/>"#), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One body whose parts answer one live type, the second across clip types:
/// the play part answers the older play, the playcollect part the newer, never
/// one request twice.
#[test]
fn response_parts_of_both_clip_types_answer_two_requests_of_one() {
    let dir = std::env::temp_dir().join(format!("pivot-render-mscml-mp3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("first.xml"), mscml_body(r#"<response request="play" n="1"/>"#))
        .unwrap();
    std::fs::write(
        dir.join("second.xml"),
        mscml_body(r#"<response request="playcollect" n="2"/>"#),
    )
    .unwrap();
    let part = |reference: &str| pivot_schema::body::Part {
        content_type: MSCML.into(),
        reference: reference.into(),
        rewrite: vec![],
        mode: Some(pivot_schema::body::BodyMode::Frozen),
        compare: None,
        content_id: None,
        headers: vec![],
        cid_linked: vec![],
    };
    let body = Body::Multipart(pivot_schema::body::MultipartBody {
        multipart: pivot_schema::body::Multipart {
            content_type: "multipart/mixed".into(),
            parts: vec![part("first.xml"), part("second.xml")],
        },
    });
    let requests = received(&[
        r#"<request><play id="p-1"/></request>"#,
        r#"<request><play id="p-2"/></request>"#,
    ]);
    let (bytes, _) =
        load_body(&body, &dir, &Booking::new("127.0.0.1", 40000), "B", &mut Echo::new(&requests))
            .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains(r#"<response id="p-1" request="play" n="1"/>"#), "{text}");
    assert!(text.contains(r#"<response id="p-2" request="play" n="2"/>"#), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The client played the clip with `play` where the recorded client used
/// `playcollect`: the recorded response answers the live play, naming its
/// command and echoing its id, every other byte as recorded.
#[test]
fn a_live_play_takes_a_recorded_playcollect_response() {
    let mut requests = received(&[r#"<request><play id="x-1"><prompt/></play></request>"#]);
    assert_eq!(
        emitted(
            &mscml_body(
                r#"<response request="playcollect" code="200" reason="returnkey" text="OK" digits="1"/>"#
            ),
            &mut requests
        ),
        mscml_body(
            r#"<response id="x-1" request="play" code="200" reason="returnkey" text="OK" digits="1"/>"#
        )
    );
}

/// The other way round, the live `playcollect` stating no id: the recorded
/// play response names `playcollect` and drops the id the capture held.
#[test]
fn a_live_playcollect_without_an_id_takes_a_recorded_play_response() {
    let mut requests =
        received(&[r#"<request><playcollect maxdigits="1"><prompt/></playcollect></request>"#]);
    assert_eq!(
        emitted(
            &mscml_body(r#"<response request="play" id="captured-2" code="200" reason="eof"/>"#),
            &mut requests
        ),
        mscml_body(r#"<response request="playcollect" code="200" reason="eof"/>"#)
    );
}

/// A response answers an unanswered request of its own type first, older
/// requests of the other clip command aside; once none of its type is left,
/// it answers the other clip command.
#[test]
fn a_response_answers_its_own_clip_type_before_the_other() {
    let mut requests = received(&[
        r#"<request><play id="p-1"><prompt/></play></request>"#,
        r#"<request><playcollect id="c-1"><prompt/></playcollect></request>"#,
    ]);
    let collected = mscml_body(r#"<response request="playcollect" code="200" reason="eof"/>"#);
    assert_eq!(
        emitted(&collected, &mut requests),
        mscml_body(r#"<response id="c-1" request="playcollect" code="200" reason="eof"/>"#),
        "the playcollect answers its own request"
    );
    assert_eq!(
        emitted(&collected, &mut requests),
        mscml_body(r#"<response id="p-1" request="play" code="200" reason="eof"/>"#),
        "no playcollect is left: the play is answered"
    );
    assert_eq!(emitted(&collected, &mut requests), collected, "nothing is left to answer");
}

/// A request answered across clip types is consumed like any other: a
/// further response of either clip type rides as recorded.
#[test]
fn a_request_answered_across_clip_types_is_consumed() {
    let mut requests = received(&[r#"<request><play id="p-1"/></request>"#]);
    let collected = mscml_body(r#"<response request="playcollect" code="200"/>"#);
    assert_eq!(
        emitted(&collected, &mut requests),
        mscml_body(r#"<response id="p-1" request="play" code="200"/>"#)
    );
    assert_eq!(emitted(&collected, &mut requests), collected);
    let played = mscml_body(r#"<response request="play" code="200"/>"#);
    assert_eq!(emitted(&played, &mut requests), played);
}

/// Only the clip commands, `play` and `playcollect`, answer each other: a
/// recorded response of any other command never takes a clip request, nor a
/// clip response another command's, and neither consumes the request.
#[test]
fn only_the_clip_commands_answer_across_types() {
    let mut requests = received(&[r#"<request><play id="p-1"/></request>"#]);
    let stopped = mscml_body(r#"<response request="stop" code="200"/>"#);
    assert_eq!(emitted(&stopped, &mut requests), stopped);
    let recorded = mscml_body(r#"<response request="playrecord" code="200"/>"#);
    assert_eq!(emitted(&recorded, &mut requests), recorded);
    assert_eq!(
        emitted(&mscml_body(r#"<response request="play" code="200"/>"#), &mut requests),
        mscml_body(r#"<response id="p-1" request="play" code="200"/>"#),
        "the play is still unanswered"
    );
    let mut stop_only = received(&[r#"<request><stop id="s-1"/></request>"#]);
    let played = mscml_body(r#"<response request="play" code="200"/>"#);
    assert_eq!(emitted(&played, &mut stop_only), played);
}
