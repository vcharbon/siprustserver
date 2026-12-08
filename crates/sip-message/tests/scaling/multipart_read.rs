//! The multipart read and compose over inputs shaped against each scan: a
//! body of bare delimiter lines (one part per line), content lines that are
//! the delimiter less its last byte (a near match at every line start), a
//! part head dense with fields and folds, and a compose that derives its
//! boundary and reads its body back.

use std::hint::black_box;

use sip_message::header::{MediaType, ParamValue};
use sip_message::multipart::Multipart;
use sip_message::{compose_multipart, Bytes, MultipartPart, SipStr};

use super::ops::Op;
use super::wire;

/// `body` read as `multipart/mixed` under [`wire::BOUNDARY`], which must
/// succeed.
fn read(body: Vec<u8>) -> Op {
    let boundary = ParamValue::Token(SipStr::owned(wire::BOUNDARY));
    let media = MediaType::new("multipart/mixed").with_param("boundary", boundary);
    let body = Bytes::from(body);
    Multipart::read(&media, &body).expect("the fixture reads");
    Box::new(move || {
        black_box(Multipart::read(&media, &body).expect("the fixture reads"));
    })
}

/// `head`, then copies of `unit` filling `size` bytes (one at least), then
/// the close delimiter.
fn repeated_then_closed(head: &str, unit: &str, size: usize) -> Vec<u8> {
    let count = (size / unit.len()).max(1);
    format!("{head}{}\r\n--{}--\r\n", unit.repeat(count), wire::BOUNDARY).into_bytes()
}

/// A body of `kib` KiB of empty parts, one delimiter line each.
pub fn read_delimiter_lines_kib(kib: usize) -> Op {
    let unit = format!("--{}\r\n\r\n", wire::BOUNDARY);
    read(repeated_then_closed("", &unit, kib * 1024))
}

/// One part whose `kib` KiB of content are lines starting with the
/// delimiter less its last byte.
pub fn read_near_delimiters_kib(kib: usize) -> Op {
    let near = &wire::BOUNDARY[..wire::BOUNDARY.len() - 1];
    let head = format!("--{}\r\nContent-Type: text/plain\r\n\r\n", wire::BOUNDARY);
    read(repeated_then_closed(&head, &format!("--{near}\r\n"), kib * 1024))
}

/// One part whose head holds `kib` KiB of short fields, each folded once.
pub fn read_dense_head_kib(kib: usize) -> Op {
    let head = format!("--{}\r\n", wire::BOUNDARY);
    let mut body = repeated_then_closed(&head, "X-A: 1\r\n 2\r\n", kib * 1024);
    let close = format!("\r\n--{}--\r\n", wire::BOUNDARY);
    let at = body.len() - close.len();
    body.splice(at..at, b"\r\nopaque".iter().copied());
    read(body)
}

/// Parts of opaque text, `kib` KiB of them, composed under a derived
/// boundary and read back.
pub fn compose_kib(kib: usize) -> Op {
    let part = MultipartPart::new("text/plain", "opaque-content-line-".repeat(10).into_bytes())
        .with_header("Content-ID", "<p@example.invalid>");
    let parts = vec![part; (kib * 1024 / 256).max(1)];
    Box::new(move || {
        black_box(compose_multipart("multipart/mixed", &parts).expect("the parts compose"));
    })
}
