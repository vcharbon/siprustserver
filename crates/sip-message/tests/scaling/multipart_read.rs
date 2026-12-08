//! The multipart read and compose over inputs shaped against each scan: a
//! body of bare delimiter lines (one part per line), content lines that are
//! the delimiter less its last byte (a near match at every line start), a
//! part head dense with fields and folds, and a compose that derives its
//! boundary and reads its body back; and the bytes a read allocates per body
//! byte, for the bodies that pack the most parts and the most fields.

use std::hint::black_box;

use alloc_counter::measure;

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

/// The bytes one [`Multipart::read`] of `body` under the boundary `b`
/// allocates, per body byte. What a read value holds it allocated, so this
/// bounds what it holds.
fn allocated_per_body_byte(body: &[u8]) -> f64 {
    let media = MediaType::new("multipart/mixed")
        .with_param("boundary", ParamValue::Token(SipStr::owned("b")));
    let body = Bytes::copy_from_slice(body);
    let (read, cost) = measure(|| Multipart::read(&media, &body));
    let read = read.expect("the fixture reads");
    assert!(!read.parts().is_empty());
    cost.bytes as f64 / body.len() as f64
}

/// A 64 KiB body of empty parts under a one-byte boundary, the most parts a
/// datagram frames.
fn empty_parts() -> Vec<u8> {
    let unit = "--b\r\n\r\n";
    format!("{}--b--\r\n", unit.repeat(65_535 / unit.len() - 1)).into_bytes()
}

/// One part whose head fills a 64 KiB body with the shortest fields.
fn dense_head() -> Vec<u8> {
    let field = "X:1\r\n";
    let fields = field.repeat((65_535 - 32) / field.len());
    format!("--b\r\n{fields}\r\nopaque\r\n--b--\r\n").into_bytes()
}

/// Bytes allocated per body byte that a read of a body of empty parts stays
/// under: one part value per 7 body bytes, measured (41.7) and given about
/// 10 %.
const EMPTY_PARTS_BYTES_PER_BODY_BYTE: f64 = 46.0;

/// Bytes allocated per body byte that a read of one part with a dense head
/// stays under: one field per 5 body bytes, measured (25.4) and given about
/// 10 %.
const DENSE_HEAD_BYTES_PER_BODY_BYTE: f64 = 28.0;

/// A read holds a bounded multiple of its body, however many parts or fields
/// the body packs.
#[test]
fn a_read_holds_a_bounded_multiple_of_its_body() {
    let empty = allocated_per_body_byte(&empty_parts());
    let dense = allocated_per_body_byte(&dense_head());
    println!("empty parts: {empty:.2} B per body byte; dense head: {dense:.2}");
    assert!(empty <= EMPTY_PARTS_BYTES_PER_BODY_BYTE, "empty parts: {empty:.2} B per body byte");
    assert!(dense <= DENSE_HEAD_BYTES_PER_BODY_BYTE, "dense head: {dense:.2} B per body byte");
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
