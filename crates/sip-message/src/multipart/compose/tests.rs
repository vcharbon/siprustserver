use proptest::prelude::*;

use super::super::{entity_parts, MultipartRefusal};
use super::*;

fn sdp() -> MultipartPart {
    MultipartPart::new("application/sdp", b"v=0\r\nc=IN IP4 192.0.2.1\r\n".to_vec())
}

fn note(text: &str) -> MultipartPart {
    MultipartPart::new("text/plain", text.as_bytes().to_vec())
}

/// RFC 2046 §5.1.1: a stated boundary is 1 to 70 `bchars`, the last no
/// space; one off that form frames nothing.
#[test]
fn a_stated_boundary_is_of_rfc_form() {
    let longest = "b".repeat(70);
    let composed = compose(&format!("multipart/mixed;boundary={longest}"), &[sdp()]).unwrap();
    assert!(composed.body.starts_with(format!("--{longest}\r\n").as_bytes()));
    for off_form in ["b".repeat(71), "a;b".into(), "b ".into(), "caf\u{e9}".into(), String::new()] {
        let container = format!("multipart/mixed;boundary=\"{off_form}\"");
        assert_eq!(
            compose(&container, &[sdp()]),
            Err(MultipartError::BoundaryForm { boundary: off_form.clone() }),
            "{off_form:?}"
        );
    }
}

/// A stated boundary held by a head line as the wire writes it, `name:
/// value`, is refused though neither the name nor the value holds it: the
/// line `--x: y` would start like the delimiter of `x: y`.
#[test]
fn a_stated_boundary_held_across_a_head_line_is_refused() {
    let joined = sdp().with_header("--x", "y");
    assert_eq!(
        compose("multipart/mixed;boundary=\"x: y\"", &[joined]),
        Err(MultipartError::BoundaryInPart { boundary: "x: y".into() })
    );
}

/// A stated boundary held by a part in another case is refused, as a derived
/// one is held by no part in any case.
#[test]
fn a_stated_boundary_held_in_another_case_is_refused() {
    let shouting = note("a\r\n--X\r\nb");
    assert_eq!(
        compose("multipart/mixed;boundary=x", &[shouting]),
        Err(MultipartError::BoundaryInPart { boundary: "x".into() })
    );
    let header = note("a").with_header("X-Note", "Bnd");
    assert_eq!(
        compose("multipart/mixed;boundary=bND", &[header]),
        Err(MultipartError::BoundaryInPart { boundary: "bND".into() })
    );
}

/// The read-back gate: framed bytes that read to other parts than those
/// framed, or that do not read, are refused, each by its own variant.
#[test]
fn a_body_that_does_not_read_back_to_its_parts_is_refused() {
    let media = MediaType::parse(&SipStr::owned("multipart/mixed;boundary=b")).unwrap();
    let parts = [Part::try_from(&note("first")).unwrap()];
    let body = |text: &str| Bytes::copy_from_slice(text.as_bytes());
    let framed = "--b\r\nContent-Type: text/plain\r\n\r\nfirst\r\n--b--\r\n";
    assert_eq!(read_back(&media, &body(framed), &parts), Ok(()));
    let other_content = "--b\r\nContent-Type: text/plain\r\n\r\nother\r\n--b--\r\n";
    assert_eq!(read_back(&media, &body(other_content), &parts), Err(MultipartError::OtherParts));
    let other_head = "--b\r\nContent-Type: text/plain\r\nX-A: 1\r\n\r\nfirst\r\n--b--\r\n";
    assert_eq!(read_back(&media, &body(other_head), &parts), Err(MultipartError::OtherParts));
    let two = "--b\r\nContent-Type: text/plain\r\n\r\nfirst\r\n--b\r\n\r\nfirst\r\n--b--\r\n";
    assert_eq!(read_back(&media, &body(two), &parts), Err(MultipartError::OtherParts));
    let unclosed = "--b\r\nContent-Type: text/plain\r\n\r\nfirst\r\n";
    assert_eq!(
        read_back(&media, &body(unclosed), &parts),
        Err(MultipartError::ReadBack(MultipartRefusal::NoClose))
    );
}

/// A coded part the stack does not read, a rendered description or another
/// type, frames as opaque content; a coded session description does not.
#[test]
fn only_a_part_the_stack_reads_is_held_to_identity_codings() {
    let rendered = sdp()
        .with_header("Content-Disposition", "render;handling=optional")
        .with_header("Content-Encoding", "gzip");
    let opaque = note("aGk=").with_header("Content-Transfer-Encoding", "base64");
    let composed = compose("multipart/mixed", &[rendered.clone(), opaque.clone()]).unwrap();
    let read = entity_parts(Some(&composed.content_type), &[], &composed.body);
    assert_eq!(read, [rendered, opaque]);
    let optional_session = sdp()
        .with_header("Content-Disposition", "session;handling=optional")
        .with_header("Content-Encoding", "gzip");
    assert_eq!(
        compose("multipart/mixed", &[optional_session]),
        Err(MultipartError::Part(MultipartRefusal::ContentEncoding { coding: "gzip".into() }))
    );
}

/// A part reads as a part of a read body would, or is never framed: a
/// `multipart/…` content that does not read, a field stated twice that a
/// part states once, a coded description.
#[test]
fn a_part_that_does_not_read_is_never_framed() {
    let inner = compose("multipart/mixed;boundary=inner", &[sdp()]).unwrap();
    let unclosed = inner.body.strip_suffix(b"--inner--\r\n").unwrap().to_vec();
    let refusals = [
        (MultipartPart::new(&inner.content_type, unclosed), MultipartRefusal::NoClose),
        (
            sdp().with_header("Content-Type", "application/sdp"),
            MultipartRefusal::Repeated { name: "Content-Type" },
        ),
        (
            note("x")
                .with_header("Content-ID", "<a@example.invalid>")
                .with_header("content-id", "<b@example.invalid>"),
            MultipartRefusal::Repeated { name: "Content-ID" },
        ),
        (
            sdp().with_header("Content-Transfer-Encoding", "base64"),
            MultipartRefusal::SdpTransferEncoding { encoding: "base64".into() },
        ),
    ];
    for (draft, refusal) in refusals {
        assert_eq!(
            compose("multipart/mixed", &[note("first"), draft.clone()]),
            Err(MultipartError::Part(refusal)),
            "{draft:?}"
        );
    }
    let closed = MultipartPart::new(&inner.content_type, inner.body.clone());
    let nested = compose("multipart/mixed", std::slice::from_ref(&closed)).unwrap();
    assert_eq!(entity_parts(Some(&nested.content_type), &[], &nested.body), [closed]);
}

/// A head value is written as it reads: its SP and HTAB edges left out.
#[test]
fn a_value_frames_without_its_edges() {
    let spaced = note("x").with_header("X-Note", " \tspaced\t ");
    let composed = compose("multipart/mixed", &[spaced]).unwrap();
    let parts = entity_parts(Some(&composed.content_type), &[], &composed.body);
    assert_eq!(parts, [note("x").with_header("X-Note", "spaced")]);
}

/// A head line a draft may state: entity headers, a line whose name or
/// value holds the stated boundaries below, a field stated twice.
fn head_line() -> impl Strategy<Value = (String, String)> {
    prop_oneof![
        Just(("Content-ID", "<a@example.invalid>")),
        Just(("Content-Disposition", "render;handling=optional")),
        Just(("Content-Transfer-Encoding", "binary")),
        Just(("Content-Transfer-Encoding", "base64")),
        Just(("Content-Type", "text/plain")),
        Just(("--x", "y")),
        Just(("X-Note", "x: y")),
        Just(("X-Note", "--x--")),
        Just(("X-Note", "boundary-")),
    ]
    .prop_map(|(name, value)| (name.to_string(), value.to_string()))
}

/// Content made of lines that frame, close or nearly do under the stated
/// boundaries below, and of noise.
fn content() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        Just(b"v=0\r\n".to_vec()),
        Just(b"\r\n--x\r\n".to_vec()),
        Just(b"\r\n--x--".to_vec()),
        Just(b"\r\n".to_vec()),
        Just(b"x: y".to_vec()),
        Just(b"boundary-".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..8),
    ];
    proptest::collection::vec(piece, 0..5).prop_map(|pieces| pieces.concat())
}

/// A nested `multipart/mixed` part: framed whole, or cut before its close.
fn nested() -> impl Strategy<Value = MultipartPart> {
    any::<bool>().prop_map(|whole| {
        let inner = compose("multipart/mixed;boundary=inner", &[sdp()]).unwrap();
        let body = if whole {
            inner.body
        } else {
            inner.body.strip_suffix(b"--inner--\r\n").unwrap().to_vec()
        };
        MultipartPart::new(inner.content_type, body)
    })
}

fn draft() -> impl Strategy<Value = MultipartPart> {
    let typed = prop_oneof![
        Just("text/plain"),
        Just("application/sdp"),
        Just("application/pidf+xml;charset=utf-8"),
    ];
    let flat = (typed, proptest::collection::vec(head_line(), 0..3), content()).prop_map(
        |(content_type, headers, payload)| MultipartPart {
            content_type: content_type.to_string(),
            headers,
            payload,
        },
    );
    prop_oneof![4 => flat, 1 => nested()]
}

fn container() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("multipart/mixed"),
        Just("multipart/alternative"),
        Just("multipart/mixed;boundary=x"),
        Just("multipart/mixed;boundary=\"x: y\""),
    ]
}

/// A draft no rule refuses: an entity head stated once, identity codings.
fn sound_draft() -> impl Strategy<Value = MultipartPart> {
    let head = prop_oneof![
        Just(Vec::new()),
        Just(vec![("Content-ID".to_string(), "<a@example.invalid>".to_string())]),
        Just(vec![
            ("Content-Disposition".to_string(), "render".to_string()),
            ("Content-Transfer-Encoding".to_string(), "binary".to_string()),
        ]),
    ];
    let typed = prop_oneof![Just("text/plain"), Just("application/sdp")];
    (typed, head, content()).prop_map(|(content_type, headers, payload)| MultipartPart {
        content_type: content_type.to_string(),
        headers,
        payload,
    })
}

proptest! {
    /// Whatever `compose` returns reads back to the drafts it was given.
    #[test]
    fn what_compose_returns_reads_back_to_its_drafts(
        container in container(),
        drafts in proptest::collection::vec(draft(), 1..4),
    ) {
        if let Ok(composed) = compose(container, &drafts) {
            let read = entity_parts(Some(&composed.content_type), &[], &composed.body);
            prop_assert_eq!(read, drafts);
        }
    }

    /// Sound drafts under a derived boundary always compose, and read back.
    #[test]
    fn sound_drafts_compose_and_read_back(
        drafts in proptest::collection::vec(sound_draft(), 1..4),
    ) {
        let composed = compose("multipart/mixed", &drafts);
        prop_assert!(composed.is_ok(), "{:?}", composed);
        let composed = composed.unwrap();
        prop_assert_eq!(entity_parts(Some(&composed.content_type), &[], &composed.body), drafts);
    }
}
