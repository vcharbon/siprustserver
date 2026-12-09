use super::*;
use crate::header::{HeaderValue, MediaType, ParamValue};
use crate::sip_str::SipStr;

fn media(raw: &str) -> MediaType {
    MediaType::parse(&SipStr::owned(raw)).unwrap()
}

/// RFC 5621 §3.1: a description framed inside a multipart body is the
/// message's offer or answer, wherever the part sits; a body typed
/// `application/sdp` is the description whole.
#[test]
fn the_sdp_range_reads_a_bare_body_and_a_framed_part_alike() {
    let bare = sdp().payload;
    assert_eq!(sdp_range(&media("application/sdp"), None, &bare), Some(0..bare.len()));
    assert_eq!(sdp_range(&media("application/sdp"), None, b""), None);

    let composed = compose("multipart/mixed", &[indata(), sdp()]).unwrap();
    let range = sdp_range(&media(&composed.content_type), None, &composed.body)
        .expect("the framed description is located");
    assert_eq!(&composed.body[range], sdp().payload.as_slice());

    let none = compose("multipart/mixed", &[indata()]).unwrap();
    assert_eq!(sdp_range(&media(&none.content_type), None, &none.body), None);
    let empty =
        compose("multipart/mixed", &[MultipartPart::new("application/sdp", Vec::new()), indata()])
            .unwrap();
    assert_eq!(sdp_range(&media(&empty.content_type), None, &empty.body), None, "an empty part");
    assert_eq!(sdp_range(&media("multipart/mixed"), None, &composed.body), None, "no boundary");
    assert_eq!(sdp_range(&media("text/plain"), None, b"v=0\r\n"), None);
}

fn sdp() -> MultipartPart {
    MultipartPart::new("application/sdp", b"v=0\r\nc=IN IP4 1.2.3.4\r\n".to_vec())
}

fn indata() -> MultipartPart {
    MultipartPart::new("application/vnd.example.indata", vec![0x77, 0x15, 0x47, 0x00, 0x0a])
        .with_header("Content-ID", "<indata@example.invalid>")
        .with_header("Content-Transfer-Encoding", "binary")
        .with_header("Content-Disposition", "signal;handling=optional")
}

/// The framing a capture shows (RFC 2046 §5.1): a delimiter line per part,
/// the part's `Content-Type`, then its further entity headers in the order
/// the caller stated them (RFC 2045 §3), a blank line, the content, and a
/// closing delimiter.
#[test]
fn parts_frame_into_the_shape_a_capture_carries() {
    let composed = compose("multipart/mixed", &[sdp(), indata()]).unwrap();
    let boundary = composed
        .content_type
        .split("boundary=")
        .nth(1)
        .expect("the composed type names its boundary")
        .to_string();
    let text = String::from_utf8_lossy(&composed.body).into_owned();
    assert!(text.starts_with(&format!("--{boundary}\r\nContent-Type: application/sdp\r\n\r\n")));
    assert!(text.contains(
        "Content-Type: application/vnd.example.indata\r\n\
             Content-ID: <indata@example.invalid>\r\n\
             Content-Transfer-Encoding: binary\r\n\
             Content-Disposition: signal;handling=optional\r\n\r\n"
    ));
    assert!(text.ends_with(&format!("--{boundary}--\r\n")));
}

/// The property the replay depends on: a payload goes out byte for byte,
/// trailing newline included, because the delimiter brings its own CRLF. The
/// body is split here the way an extractor does, each part's content read
/// back.
#[test]
fn a_part_payload_rides_byte_exact_including_a_trailing_newline() {
    let composed = compose("multipart/mixed", &[sdp(), indata()]).unwrap();
    let boundary = composed.content_type.split("boundary=").nth(1).unwrap().as_bytes().to_vec();
    let delim = [b"--".as_slice(), &boundary].concat();
    let text = composed.body.clone();
    let mut contents: Vec<Vec<u8>> = Vec::new();
    let mut at = 0usize;
    while let Some(i) = find(&text[at..], &delim) {
        let block_start = at + i + delim.len();
        if text[block_start..].starts_with(b"--") {
            break;
        }
        let rest = &text[block_start + 2..];
        let head = find(rest, b"\r\n\r\n").expect("part headers end");
        let content_start = block_start + 2 + head + 4;
        let next = find(&text[content_start..], &delim).expect("next delimiter");
        contents.push(text[content_start..content_start + next - 2].to_vec());
        at = content_start + next;
    }
    assert_eq!(contents.len(), 2);
    assert_eq!(contents[0], sdp().payload, "the SDP part is byte-exact");
    assert_eq!(contents[1], indata().payload, "the binary part is byte-exact");
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Same parts, same framing: a replayed body does not churn between runs.
#[test]
fn the_derived_boundary_is_a_function_of_the_parts() {
    let once = compose("multipart/mixed", &[sdp(), indata()]).unwrap();
    let twice = compose("multipart/mixed", &[sdp(), indata()]).unwrap();
    assert_eq!(once, twice);
    let other = compose("multipart/mixed", &[sdp()]).unwrap();
    assert_ne!(once.content_type, other.content_type);
}

/// RFC 2046 §5.1.1 allows a boundary of 1 to 70 characters. Whatever a part's
/// head holds, the derived one is a boundary a reader accepts, no line of the
/// framed body starts like a delimiter that is none, and the parts read back:
/// here a head line holding the boundary the parts derive without it, then a
/// run of `-`, in a stated part and in a lifted description.
#[test]
fn a_derived_boundary_is_a_boundary_whatever_a_part_head_holds() {
    let planted = |content_type: &str| {
        let boundary = content_type.split("boundary=").nth(1).expect("a derived boundary");
        format!("{boundary}{}", "-".repeat(200))
    };

    let seed = compose("multipart/mixed", &[sdp(), data()]).unwrap();
    let parts = [sdp(), data().with_header("X-Note", planted(&seed.content_type))];
    let composed = compose("multipart/mixed", &parts).unwrap();
    let used = composed.content_type.split("boundary=").nth(1).unwrap();
    assert!(Boundary::parse(used).is_ok(), "{used} is no RFC 2046 boundary");
    assert_eq!(entity_parts(Some(&composed.content_type), &[], &composed.body), parts);

    let source = "multipart/mixed;boundary=source";
    let seed = attach(Some(source), &[], &compose(source, &[sdp()]).unwrap().body, &[data()]);
    let note = planted(&seed.content_type.expect("a body"));
    let framed = compose(source, &[sdp().with_header("X-Note", note.clone())]).unwrap();
    let attached = attach(Some(source), &[], &framed.body, &[data()]);
    let content_type = attached.content_type.expect("a body");
    let used = content_type.split("boundary=").nth(1).unwrap();
    assert!(Boundary::parse(used).is_ok(), "{used} is no RFC 2046 boundary");
    let lifted = entity_parts(Some(&content_type), &[], &attached.body);
    assert_eq!(lifted.len(), 2, "{}", String::from_utf8_lossy(&attached.body));
    assert_eq!(lifted[0].headers, [("X-Note".to_string(), note)]);
}

/// A caller that states its own boundary keeps it — and is refused when a
/// part's payload or head holds it, rather than framing a body nothing can
/// split.
#[test]
fn a_stated_boundary_is_honoured_and_a_colliding_one_is_refused() {
    let composed = compose("multipart/mixed;boundary=unique-boundary-1", &[sdp()]).unwrap();
    assert_eq!(composed.content_type, "multipart/mixed;boundary=unique-boundary-1");
    assert!(composed.body.starts_with(b"--unique-boundary-1\r\n"));
    let hostile = MultipartPart::new("text/plain", b"x unique-boundary-1 x".to_vec());
    assert_eq!(
        compose("multipart/mixed;boundary=unique-boundary-1", &[hostile]),
        Err(MultipartError::BoundaryInPart { boundary: "unique-boundary-1".into() })
    );
    let in_head = sdp().with_header("--unique-boundary-1x", "v");
    assert_eq!(
        compose("multipart/mixed;boundary=unique-boundary-1", &[in_head]),
        Err(MultipartError::BoundaryInPart { boundary: "unique-boundary-1".into() })
    );
}

/// The BINARY-IDENTITY proof for MIME framing: what [`decompose`] locates,
/// [`compose`] puts back. A captured body in the corpus's shape — an offer,
/// a location body whose content type states a `charset` and whose block
/// carries a `Content-ID`, and a binary payload ending in 0x0a — decomposes
/// and recomposes to the SAME BYTES. The container's boundary is the ONE
/// substitution (a replay regenerates it); the equality then leaves nothing
/// else free to move. The parts recompose as a replay does: the located
/// content, the part's own content type with its parameters, its id, then
/// its other entity headers in the order the walk read them.
#[test]
fn a_captured_multipart_body_recomposes_byte_identically_bar_its_boundary() {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(b"--unique-boundary-1\r\nContent-Type: application/sdp\r\n\r\n");
    body.extend_from_slice(b"v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 16804 RTP/AVP 8");
    body.extend_from_slice(
        b"\r\n--unique-boundary-1\r\n\
              Content-Type: application/pidf+xml;charset=utf-8\r\n\
              Content-ID: <geoloc@example.invalid>\r\n\
              Content-Disposition: render;handling=optional\r\n\r\n",
    );
    body.extend_from_slice(b"<presence/>");
    body.extend_from_slice(
        b"\r\n--unique-boundary-1\r\n\
              Content-Type: application/vnd.example.indata\r\n\
              Content-Transfer-Encoding: binary\r\n\
              Content-Disposition: signal;handling=optional\r\n\r\n",
    );
    body.extend_from_slice(&[0x77, 0x15, 0x47, 0x00, 0x83, 0x11, 0x89, 0x07, 0x0a]);
    body.extend_from_slice(b"\r\n--unique-boundary-1--\r\n");

    let located = decompose(&body, "unique-boundary-1").expect("the body reads");
    assert_eq!(located.len(), 3);
    let parts: Vec<MultipartPart> = located
        .iter()
        .map(|p| {
            let payload = body[p.offset..p.offset + p.len].to_vec();
            let mut part = MultipartPart::new(p.content_type(), payload);
            if let Some(id) = p.content_id() {
                part = part.with_header("Content-ID", id);
            }
            for (name, value) in p.headers() {
                part = part.with_header(name, value);
            }
            part
        })
        .collect();
    let composed = compose("multipart/mixed", &parts).expect("the parts frame");
    let derived = composed
        .content_type
        .strip_prefix("multipart/mixed;boundary=")
        .expect("the container states its own type and the boundary it derived");

    let recomposed = replace_bytes(&composed.body, derived.as_bytes(), b"unique-boundary-1");
    assert_eq!(
        String::from_utf8_lossy(&recomposed),
        String::from_utf8_lossy(&body),
        "the recomposed body differs from the captured one beyond its boundary"
    );
    assert_eq!(recomposed, body, "the difference is not a UTF-8 artefact");
}

/// `haystack` with every occurrence of `from` replaced by `to`.
fn replace_bytes(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut at = 0usize;
    while at < haystack.len() {
        match find(&haystack[at..], from) {
            Some(i) => {
                out.extend_from_slice(&haystack[at..at + i]);
                out.extend_from_slice(to);
                at += i + from.len();
            }
            None => {
                out.extend_from_slice(&haystack[at..]);
                break;
            }
        }
    }
    out
}

#[test]
fn a_non_multipart_container_and_an_empty_part_list_are_refused() {
    assert_eq!(
        compose("application/sdp", &[sdp()]),
        Err(MultipartError::NotMultipart { content_type: "application/sdp".into() })
    );
    assert_eq!(compose("multipart/mixed", &[]), Err(MultipartError::NoParts));
}

fn data() -> MultipartPart {
    MultipartPart::new("application/vnd.example.data", vec![0x77, 0x15, 0x00, 0x0a])
        .with_header("Content-ID", "<data@example.invalid>")
        .with_header("Content-Transfer-Encoding", "binary")
}

fn location() -> MultipartPart {
    MultipartPart::new("application/pidf+xml", b"<presence/>".to_vec())
        .with_header("Content-ID", "<loc@example.invalid>")
}

/// RFC 5621 §3: a bare description beside parts frames as
/// `multipart/mixed`, description first and byte-exact, the parts after it
/// with their own entity headers, `MIME-Version` on the message.
#[test]
fn a_bare_description_and_parts_frame_as_multipart_mixed() {
    let attached = attach(Some("application/sdp"), &[], &sdp().payload, &[data()]);
    let ct = attached.content_type.as_deref().expect("a body");
    assert!(media(ct).is("multipart/mixed"), "{ct}");
    assert_eq!(attached.headers, [("MIME-Version".to_string(), "1.0".to_string())]);
    let boundary = media(ct).param("boundary").and_then(ParamValue::as_str).unwrap().to_string();
    let parts = decompose(&attached.body, &boundary).expect("the body reads");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].content_type(), "application/sdp");
    assert_eq!(&attached.body[parts[0].offset..][..parts[0].len], sdp().payload.as_slice());
    assert_eq!(parts[1].content_type(), "application/vnd.example.data");
    assert_eq!(parts[1].content_id(), Some("<data@example.invalid>"));
    assert_eq!(&attached.body[parts[1].offset..][..parts[1].len], data().payload.as_slice());
}

/// The parts replace every non-description part the source frames; the
/// framed description keeps its own entity headers.
#[test]
fn the_parts_replace_the_sources_other_parts() {
    let source = compose(
        "multipart/mixed",
        &[sdp().with_header("Content-Disposition", "session"), location()],
    )
    .unwrap();
    let attached = attach(Some(&source.content_type), &[], &source.body, &[data()]);
    let ct = attached.content_type.unwrap();
    let boundary = media(&ct).param("boundary").and_then(ParamValue::as_str).unwrap().to_string();
    let parts = decompose(&attached.body, &boundary).expect("the body reads");
    let types: Vec<&str> = parts.iter().map(LocatedPart::content_type).collect();
    assert_eq!(types, ["application/sdp", "application/vnd.example.data"]);
    assert_eq!(parts[0].headers(), [("Content-Disposition".to_string(), "session".to_string())]);
}

/// Without a description one part is the body, its entity headers and
/// `MIME-Version` the message's; several frame as `multipart/mixed`; none
/// leave no body.
#[test]
fn without_a_description_one_part_is_the_body() {
    let one = attach(None, &[], b"", &[location()]);
    assert_eq!(one.content_type.as_deref(), Some("application/pidf+xml"));
    assert_eq!(
        one.headers,
        [
            ("MIME-Version".to_string(), "1.0".to_string()),
            ("Content-ID".to_string(), "<loc@example.invalid>".to_string())
        ]
    );
    assert_eq!(one.body, location().payload);

    let several = attach(Some("text/plain"), &[], b"note", &[location(), data()]);
    assert!(media(several.content_type.as_deref().unwrap()).is("multipart/mixed"));
    assert_eq!(several.headers, [("MIME-Version".to_string(), "1.0".to_string())]);

    let none = attach(None, &[], b"", &[]);
    assert_eq!(
        none,
        Attached { content_type: None, headers: Vec::new(), body: Vec::new(), refused: Vec::new() }
    );
    let bare = attach(Some("application/sdp"), &[], &sdp().payload, &[]);
    assert_eq!(bare.content_type.as_deref(), Some("application/sdp"));
    assert!(bare.headers.is_empty(), "a description alone is no MIME entity of ours");
    assert_eq!(bare.body, sdp().payload);
}

/// RFC 2045 §9: `MIME-Version` and the `Content-` fields describe the body.
#[test]
fn the_entity_headers_are_mime_version_and_the_content_fields() {
    for name in ["MIME-Version", "mime-version", "Content-ID", "content-disposition"] {
        assert!(is_entity_header(name), "{name}");
    }
    for name in ["Contact", "Content-", "Via", "X-Content-Id"] {
        assert!(!is_entity_header(name), "{name}");
    }
}

/// A part's own `Content-Type` header types it; its `MIME-Version` and
/// its structural `Content-Length` never ride, lifted or framed.
#[test]
fn a_parts_message_level_headers_are_filtered() {
    let stated = MultipartPart::new("application/octet-stream", b"hello".to_vec())
        .with_header("Content-Type", "application/vnd.example.data")
        .with_header("MIME-Version", "1.0")
        .with_header("Content-Length", "5")
        .with_header("Content-ID", "<d@example.invalid>");
    let one = attach(None, &[], b"", std::slice::from_ref(&stated));
    assert_eq!(one.content_type.as_deref(), Some("application/vnd.example.data"));
    assert_eq!(
        one.headers,
        [
            ("MIME-Version".to_string(), "1.0".to_string()),
            ("Content-ID".to_string(), "<d@example.invalid>".to_string())
        ]
    );

    let framed = attach(Some("application/sdp"), &[], &sdp().payload, &[stated]);
    let ct = media(framed.content_type.as_deref().unwrap());
    let boundary = ct.param("boundary").and_then(ParamValue::as_str).unwrap().to_string();
    let parts = decompose(&framed.body, &boundary).expect("the body reads");
    assert_eq!(parts[1].content_type(), "application/vnd.example.data");
    assert_eq!(
        parts[1].entity_headers(),
        [("Content-ID".to_string(), "<d@example.invalid>".to_string())]
    );
}

/// RFC 2045 §9: a part lifted to be the body lifts only its `Content-` lines
/// onto the message; any other head line is left out and named. Framed, the
/// same lines stay in the part's head.
#[test]
fn a_lifted_part_lifts_only_its_entity_headers() {
    let stated = location()
        .with_header("Replaces", "abc@192.0.2.1;to-tag=1;from-tag=2")
        .with_header("Authorization", "Digest username=\"u\"")
        .with_header("Content-Disposition", "render");
    let one = attach(None, &[], b"", std::slice::from_ref(&stated));
    assert_eq!(
        one.headers,
        [
            ("MIME-Version".to_string(), "1.0".to_string()),
            ("Content-ID".to_string(), "<loc@example.invalid>".to_string()),
            ("Content-Disposition".to_string(), "render".to_string())
        ]
    );
    let reasons: Vec<&str> = one.refused.iter().map(|r| r.reason.as_str()).collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons[0].starts_with("Replaces:") && reasons[1].starts_with("Authorization:"));

    let framed = attach(Some("application/sdp"), &[], &sdp().payload, &[stated]);
    assert_eq!(framed.headers, [("MIME-Version".to_string(), "1.0".to_string())]);
    assert!(framed.refused.is_empty(), "{:?}", framed.refused);
    let ct = media(framed.content_type.as_deref().unwrap());
    let boundary = ct.param("boundary").and_then(ParamValue::as_str).unwrap().to_string();
    let parts = decompose(&framed.body, &boundary).expect("the body reads");
    let entity_headers = parts[1].entity_headers();
    let names: Vec<&str> = entity_headers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["Content-ID", "Replaces", "Authorization", "Content-Disposition"]);
}

/// A framed description lifted alone keeps its `Content-` lines; any other
/// line of its head is left out and named.
#[test]
fn a_lifted_description_lifts_only_its_entity_headers() {
    let sdp_text = String::from_utf8(sdp().payload).unwrap();
    let body = [
        "--b\r\nContent-Type: application/sdp\r\nReplaces: abc@192.0.2.1\r\n",
        "Content-ID: <s@x>\r\n\r\n",
        &sdp_text,
        "\r\n--b--\r\n",
    ]
    .concat();
    let attached = attach(Some("multipart/mixed;boundary=b"), &[], body.as_bytes(), &[]);
    assert_eq!(attached.content_type.as_deref(), Some("application/sdp"));
    assert_eq!(attached.headers, [("Content-ID".to_string(), "<s@x>".to_string())]);
    assert_eq!(attached.refused.len(), 1, "{:?}", attached.refused);
    assert!(attached.refused[0].reason.starts_with("Replaces:"));
}

/// The description keeps its entity headers: a framed one in wire order, a
/// bare one those the message stated for it.
#[test]
fn the_description_keeps_its_entity_headers_in_order() {
    let source = compose(
        "multipart/mixed",
        &[
            sdp()
                .with_header("Content-Disposition", "session")
                .with_header("Content-ID", "<s@example.invalid>"),
            location(),
        ],
    )
    .unwrap();
    let attached = attach(Some(&source.content_type), &[], &source.body, &[data()]);
    let boundary = media(attached.content_type.as_deref().unwrap())
        .param("boundary")
        .and_then(ParamValue::as_str)
        .unwrap()
        .to_string();
    let parts = decompose(&attached.body, &boundary).expect("the body reads");
    assert_eq!(
        parts[0].entity_headers(),
        [
            ("Content-Disposition".to_string(), "session".to_string()),
            ("Content-ID".to_string(), "<s@example.invalid>".to_string())
        ]
    );

    let message = [
        ("Content-Disposition".to_string(), "session".to_string()),
        ("MIME-Version".to_string(), "1.0".to_string()),
        ("Content-Length".to_string(), "40".to_string()),
    ];
    let bare = attach(Some("application/sdp"), &message, &sdp().payload, &[data()]);
    let boundary = media(bare.content_type.as_deref().unwrap())
        .param("boundary")
        .and_then(ParamValue::as_str)
        .unwrap()
        .to_string();
    let parts = decompose(&bare.body, &boundary).expect("the body reads");
    assert_eq!(
        parts[0].entity_headers(),
        [("Content-Disposition".to_string(), "session".to_string())]
    );
}

/// `attach` lifts the description [`sdp_range`] locates, with its own part
/// head: past an `early-session` part to the session's, and out of a nested
/// `multipart/alternative`.
#[test]
fn attach_lifts_the_description_sdp_range_locates() {
    let early = MultipartPart::new("application/sdp", b"v=0\r\nc=IN IP4 5.6.7.8\r\n".to_vec())
        .with_header("Content-Disposition", "early-session");
    let source =
        compose("multipart/mixed", &[early, sdp().with_header("Content-ID", "<s@x>")]).unwrap();
    let range = sdp_range(&media(&source.content_type), None, &source.body).unwrap();
    assert_eq!(&source.body[range], sdp().payload.as_slice());
    let attached = attach(Some(&source.content_type), &[], &source.body, &[data()]);
    let boundary = media(attached.content_type.as_deref().unwrap())
        .param("boundary")
        .and_then(ParamValue::as_str)
        .unwrap()
        .to_string();
    let parts = decompose(&attached.body, &boundary).expect("the body reads");
    assert_eq!(parts.len(), 2, "{parts:?}");
    assert_eq!(&attached.body[parts[0].offset..][..parts[0].len], sdp().payload.as_slice());
    assert_eq!(parts[0].entity_headers(), [("Content-ID".to_string(), "<s@x>".to_string())]);

    let inner = compose("multipart/alternative", &[location(), sdp()]).unwrap();
    let nested = compose(
        "multipart/mixed",
        &[MultipartPart::new(inner.content_type.clone(), inner.body.clone()), data()],
    )
    .unwrap();
    let range = sdp_range(&media(&nested.content_type), None, &nested.body).unwrap();
    assert_eq!(&nested.body[range], sdp().payload.as_slice());
    let attached = attach(Some(&nested.content_type), &[], &nested.body, &[]);
    assert_eq!(attached.content_type.as_deref(), Some("application/sdp"));
    assert_eq!(attached.body, sdp().payload);
}

/// A bare description disposed `early-session` or `render` is no session's,
/// and `attach` lifts none.
#[test]
fn a_bare_description_counts_only_as_a_sessions() {
    let bare = sdp().payload;
    let ct = media("application/sdp");
    assert_eq!(sdp_range(&ct, Some("session;handling=required"), &bare), Some(0..bare.len()));
    for disposition in ["early-session", "render", "Early-Session;handling=optional", "?"] {
        assert_eq!(sdp_range(&ct, Some(disposition), &bare), None, "{disposition}");
    }
    let message = [("Content-Disposition".to_string(), "early-session".to_string())];
    let attached = attach(Some("application/sdp"), &message, &bare, &[data()]);
    assert_eq!(attached.content_type.as_deref(), Some("application/vnd.example.data"));
}

/// The search goes four multipart levels down, the message's own included;
/// a fifth level is never composed.
#[test]
fn the_search_stops_at_the_depth_cap() {
    let mut part = sdp();
    for _ in 0..4 {
        let framed = compose("multipart/mixed", &[part]).unwrap();
        part = MultipartPart::new(framed.content_type, framed.body);
    }
    assert!(sdp_range(&media(&part.content_type), None, &part.payload).is_some());
    assert_eq!(
        compose("multipart/mixed", &[part]),
        Err(MultipartError::Part(MultipartRefusal::TooDeep { max: 4 }))
    );
}

/// A part with no head is `text/plain` and keeps every byte; a part head's
/// `Content-Length` is one of its headers.
#[test]
fn a_part_reads_its_head_and_keeps_its_content() {
    let body = b"--b\r\n\r\nline one\r\n--b\r\nContent-Type: application/sdp\r\n\
                 Content-Length: 4\r\n\r\nv=0\n\r\n--b--\r\n";
    let parts = decompose(body, "b").expect("the body reads");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].content_type(), "text/plain");
    assert_eq!(&body[parts[0].offset..][..parts[0].len], b"line one");
    assert_eq!(parts[1].entity_headers(), [("Content-Length".to_string(), "4".to_string())]);
    assert_eq!(&body[parts[1].offset..][..parts[1].len], b"v=0\n", "the 0x0a is content");
}

/// The description `attach` lifts keeps no `Content-Length` or `MIME-Version`
/// of its head. A head holding a line no writer could frame (a control byte,
/// a line break in a value, a name off `token`, bytes that are not UTF-8)
/// does not read, so no line of it reaches the body `attach` builds.
#[test]
fn attach_lifts_a_description_head_it_can_write() {
    let sdp_text = String::from_utf8(sdp().payload).unwrap();
    let length = format!("Content-Length: {}\r\n", sdp_text.len());
    let framed = |line: &[u8]| {
        [
            b"--b\r\nContent-Type: application/sdp\r\n".as_slice(),
            length.as_bytes(),
            b"MIME-Version: 1.0\r\n",
            line,
            b"Content-ID: <s@x>\r\n\r\n",
            sdp_text.as_bytes(),
            b"\r\n--b--\r\n",
        ]
        .concat()
    };
    let attached = attach(
        Some("multipart/mixed;boundary=b"),
        &[],
        &framed(b"Content-Description: cafe\r\n"),
        &[],
    );
    assert_eq!(attached.content_type.as_deref(), Some("application/sdp"));
    assert_eq!(
        attached.headers,
        [
            ("Content-Description".to_string(), "cafe".to_string()),
            ("Content-ID".to_string(), "<s@x>".to_string())
        ]
    );
    assert!(attached.refused.is_empty(), "{:?}", attached.refused);

    for unwritable in [
        b"Content-Description: caf\xe9\r\n".as_slice(),
        b"X-N: a\x00b\r\n",
        b"X-N: a\x07b\r\n",
        b"X-A: a\nInjected: 1\r\n",
        b"X B: 2\r\n",
    ] {
        let attached =
            attach(Some("multipart/mixed;boundary=b"), &[], &framed(unwritable), &[data()]);
        assert_eq!(
            attached.content_type.as_deref(),
            Some("application/vnd.example.data"),
            "{:?}: no description lifted",
            String::from_utf8_lossy(unwritable)
        );
        assert_eq!(attached.body, data().payload);
    }
}

/// Which entity part holds the description: the one `attach` lifts, nested or
/// not; none for a bare early-session body.
#[test]
fn the_description_entity_is_the_part_attach_lifts() {
    let early = sdp().with_header("Content-Disposition", "early-session");
    let framed = compose("multipart/mixed", &[early.clone(), indata(), sdp()]).unwrap();
    assert_eq!(description_entity(Some(&framed.content_type), &[], &framed.body), Some(2));
    let inner = compose("multipart/alternative", &[location(), sdp()]).unwrap();
    let nested = compose(
        "multipart/mixed",
        &[data(), MultipartPart::new(inner.content_type.clone(), inner.body.clone())],
    )
    .unwrap();
    assert_eq!(description_entity(Some(&nested.content_type), &[], &nested.body), Some(1));
    assert_eq!(description_entity(Some("application/sdp"), &[], &sdp().payload), Some(0));
    let disposed = [("Content-Disposition".to_string(), "early-session".to_string())];
    assert_eq!(description_entity(Some("application/sdp"), &disposed, &sdp().payload), None);
}

/// RFC 2046 §5.1.5: a `multipart/digest` part stating no type is a message.
#[test]
fn a_digest_part_stating_no_type_is_a_message() {
    let body = b"--b\r\n\r\nFrom: a\r\n--b--\r\n";
    let parts = entity_parts(Some("multipart/digest;boundary=b"), &[], body);
    assert_eq!(parts[0].content_type, "message/rfc822");
    let parts = entity_parts(Some("multipart/mixed;boundary=b"), &[], body);
    assert_eq!(parts[0].content_type, "text/plain");
}

/// A body's entity parts: each part of a multipart body, or the bare body
/// as one part described by the message's entity headers.
#[test]
fn a_bodys_entity_parts() {
    let message = [
        ("Content-ID".to_string(), "<x@example.invalid>".to_string()),
        ("Geolocation".to_string(), "<cid:x@example.invalid>".to_string()),
    ];
    let bare = entity_parts(Some("application/pidf+xml"), &message, b"<presence/>");
    assert_eq!(
        bare,
        [MultipartPart::new("application/pidf+xml", b"<presence/>".to_vec())
            .with_header("Content-ID", "<x@example.invalid>")],
        "a non-entity header stays the message's"
    );
    let framed = compose("multipart/mixed", &[sdp(), data()]).unwrap();
    let parts = entity_parts(Some(&framed.content_type), &[], &framed.body);
    assert_eq!(parts, [sdp(), data()]);
    assert!(entity_parts(Some("application/sdp"), &[], b"").is_empty());
    assert!(entity_parts(None, &[], b"v=0").is_empty());
}

/// A part serializes its bytes as base64 text and reads them back.
#[test]
fn a_part_serializes_its_bytes_as_base64() {
    let json = serde_json::to_value(data()).unwrap();
    assert_eq!(json["payload"], "dxUACg==");
    assert_eq!(serde_json::from_value::<MultipartPart>(json).unwrap(), data());
}

#[test]
fn every_entity_header_value_is_located_in_the_body() {
    let body =
        b"--b\r\nContent-Type: text/plain\r\nContent-ID:  <x@example.com> \r\n\r\nhi\r\n--b--\r\n";
    let read =
        Multipart::read(&media("multipart/mixed;boundary=b"), &bytes::Bytes::from_static(body))
            .unwrap();
    let fields = read.parts()[0].head().fields();
    let spans: Vec<(&str, &[u8])> = fields.iter().map(|f| (f.name(), &body[f.span()])).collect();
    assert_eq!(
        spans,
        [("Content-Type", &b"text/plain"[..]), ("Content-ID", &b"<x@example.com>"[..])]
    );
}

/// RFC 2046 §5.1.1: a boundary is 1 to 70 characters; under a longer one a
/// body frames nothing.
#[test]
fn a_boundary_of_70_characters_frames_its_parts_and_a_longer_one_none() {
    let framed = |boundary: &str| {
        format!("--{boundary}\r\nContent-Type: text/plain\r\n\r\nhi\r\n--{boundary}--\r\n")
    };
    let longest = "b".repeat(70);
    assert_eq!(decompose(framed(&longest).as_bytes(), &longest).map(|parts| parts.len()), Ok(1));
    for boundary in ["b".repeat(71), "b".repeat(2000)] {
        let body = framed(&boundary);
        let refused = decompose(body.as_bytes(), &boundary);
        assert!(matches!(refused, Err(MultipartRefusal::BoundaryForm { .. })), "{refused:?}");
    }
}

/// A stated part that does not read as a part (a field it may state once
/// stated twice, a `multipart/…` content that does not read) is left out
/// whole and named; the description and the other parts ride.
#[test]
fn attach_leaves_out_a_part_that_does_not_read() {
    let twice = location().with_header("content-id", "<again@example.invalid>");
    let inner = compose("multipart/mixed;boundary=inner", &[location()]).unwrap();
    let unclosed = inner.body.strip_suffix(b"--inner--\r\n").unwrap().to_vec();
    let nested = MultipartPart::new(inner.content_type, unclosed);
    let attached = attach(Some("application/sdp"), &[], &sdp().payload, &[twice, nested, data()]);
    let positions: Vec<_> = attached.refused.iter().map(|r| r.position).collect();
    assert_eq!(positions, [crate::write_check::Position::BodyPart; 2], "{:?}", attached.refused);
    let parts = entity_parts(attached.content_type.as_deref(), &[], &attached.body);
    assert_eq!(parts, [sdp(), data()]);
}

/// A bare description is checked as a part like any other: a line of the
/// message's that cannot be written whole is left out and the description
/// rides.
#[test]
fn a_bare_description_is_checked_as_a_part() {
    let message = [("Content-ID".to_string(), "<a\u{7}b@example.invalid>".to_string())];
    let attached = attach(Some("application/sdp"), &message, &sdp().payload, &[data()]);
    assert_eq!(attached.refused.len(), 1, "{:?}", attached.refused);
    let parts = entity_parts(attached.content_type.as_deref(), &[], &attached.body);
    assert_eq!(parts, [sdp(), data()]);
}

/// A bare SDP body the message states a transfer encoding of that is no
/// identity one (RFC 2045 §6.2, RFC 5621 §3.2) holds no description, as
/// ingress refuses it: no reader locates one and `attach` lifts none.
#[test]
fn a_bare_description_coded_in_no_identity_encoding_is_none() {
    for (encoding, holds) in [("base64", false), ("quoted-printable", false), ("8bit", true)] {
        let coded = [("Content-Transfer-Encoding".to_string(), encoding.to_string())];
        let body = &sdp().payload;
        let found = description_entity(Some("application/sdp"), &coded, body);
        assert_eq!(found.is_some(), holds, "{encoding}");
        let head = format!(
            "INVITE sip:b@example.invalid SIP/2.0\r\nContent-Type: application/sdp\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n"
        );
        assert_eq!(head_sdp_range(head.as_bytes(), body).is_some(), holds, "{encoding}");
        let attached = attach(Some("application/sdp"), &coded, body, &[data()]);
        assert!(attached.refused.is_empty(), "{:?}", attached.refused);
        let parts = entity_parts(attached.content_type.as_deref(), &[], &attached.body);
        let lifted = parts.first().is_some_and(|p| p.content_type == "application/sdp");
        assert_eq!(lifted, holds, "{encoding}: {parts:?}");
    }
}

/// A part line the wire cannot carry whole — a CR or LF in a value, a name
/// off `token` — is never framed: compose refuses it, attach leaves it out
/// and names it.
#[test]
fn a_part_line_with_a_line_break_is_never_framed() {
    let split = location().with_header("X-Note", "a\r\nContent-Type: text/plain");
    assert!(matches!(
        compose("multipart/mixed", &[split.clone(), data()]),
        Err(MultipartError::Unwritable(_))
    ));
    let bad_type = MultipartPart::new("text/plain\r\nX-Evil: 1", b"x".to_vec());
    assert!(matches!(
        compose("multipart/mixed", &[bad_type.clone(), data()]),
        Err(MultipartError::Unwritable(_))
    ));

    let attached = attach(None, &[], b"", &[split, bad_type, data()]);
    assert_eq!(attached.refused.len(), 2, "{:?}", attached.refused);
    let text = String::from_utf8_lossy(&attached.body);
    assert!(!text.contains("X-Note") && !text.contains("X-Evil"), "{text}");
    assert!(text.contains("<loc@example.invalid>"), "the part rides without the line: {text}");
    assert!(text.contains("<data@example.invalid>"), "{text}");
    let one = attach(None, &[], b"", &[location().with_header("X/Bad", "v")]);
    assert_eq!(one.refused.len(), 1);
    assert!(one.headers.iter().all(|(name, _)| name != "X/Bad"), "{:?}", one.headers);
}

/// RFC 2045 §4: `MIME-Version` is stated for a part of the caller's that the
/// body carries; a caller's part refused leaves a lone description bare,
/// stating none.
#[test]
fn mime_version_rides_only_with_a_callers_part() {
    let refused = MultipartPart::new("bad\0", b"x".to_vec());
    let bare = attach(Some("application/sdp"), &[], &sdp().payload, &[refused]);
    assert_eq!(bare.content_type.as_deref(), Some("application/sdp"));
    assert!(bare.headers.iter().all(|(name, _)| name != "MIME-Version"), "{:?}", bare.headers);
    assert_eq!(bare.refused.len(), 1, "{:?}", bare.refused);
}
