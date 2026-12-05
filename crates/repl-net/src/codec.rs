//! Single-frame positional-msgpack codec.
//!
//! Encode/decode is **hand-rolled** over the low-level `rmp` crate so the wire
//! layout is exactly the tag-led array in ADR-0011 X9 (a `serde`-derived enum
//! would not emit clean `[tag, ...]` arrays). Encoding is **deterministic**:
//! the same [`Frame`] always produces identical bytes — `rmp`'s `write_*`
//! helpers pick the minimal marker for each value, and we never iterate an
//! unordered collection.

use std::sync::Arc;

use rmp::decode::{self, NumValueReadError, ValueReadError};
use rmp::encode::{self, ByteBuf};
use rmp::Marker;

use crate::frame::{tag, Frame, Op, Partition, UnknownDiscriminant, Watermark};

/// Failure decoding a single replication frame. Every malformed input lands
/// here as a typed error — the decoder never panics.
#[derive(Debug, thiserror::Error)]
pub enum ReplCodecError {
    /// The outer value was not a msgpack array, or its length did not match the
    /// tag's fixed arity.
    #[error("malformed frame array: {0}")]
    MalformedArray(String),
    /// Element 0 was not one of the known frame tags.
    #[error("unknown frame tag: {0}")]
    UnknownTag(u64),
    /// An enum-coded byte (mode / op / partition) was out of range.
    #[error("unknown discriminant for {field}: {value}")]
    UnknownDiscriminant {
        /// Which field rejected the byte.
        field: &'static str,
        /// The offending value.
        value: u8,
    },
    /// A value had the wrong msgpack type or was out of range for its Rust type.
    #[error("type error at {at}: {detail}")]
    Type {
        /// Which element failed (for diagnostics).
        at: &'static str,
        /// What went wrong.
        detail: String,
    },
    /// The buffer ended before the frame was fully read.
    #[error("truncated frame: {0}")]
    Truncated(String),
    /// A string element was not valid UTF-8.
    #[error("invalid utf-8 in {at}")]
    Utf8 {
        /// Which element held the bad bytes.
        at: &'static str,
    },
    /// An element to encode is longer than msgpack's 32-bit length.
    #[error("{at} of length {len} exceeds the 32-bit msgpack length")]
    TooLong {
        /// Which element was too long.
        at: &'static str,
        /// Its length, in bytes or items.
        len: usize,
    },
}

impl From<UnknownDiscriminant> for ReplCodecError {
    fn from(u: UnknownDiscriminant) -> Self {
        ReplCodecError::UnknownDiscriminant { field: u.field, value: u.value }
    }
}

// --- encode ----------------------------------------------------------------

/// Encode a single frame to a fresh `Vec<u8>` (one positional-msgpack array).
///
/// Deterministic: same frame → identical bytes. A string, a body or an index
/// list longer than msgpack's 32-bit length is [`ReplCodecError::TooLong`].
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>, ReplCodecError> {
    let mut out = Vec::new();
    encode_frame_onto(frame, &mut out)?;
    Ok(out)
}

/// Append the bytes [`encode_frame`] makes of `frame` to `out`, with no
/// buffer of their own. On an error `out` is left as it was.
pub fn encode_frame_onto(frame: &Frame, out: &mut Vec<u8>) -> Result<(), ReplCodecError> {
    let start = out.len();
    let mut enc = Encoder(ByteBuf::from_vec(std::mem::take(out)));
    let encoded = enc.frame(frame);
    *out = enc.0.into_vec();
    if encoded.is_err() {
        out.truncate(start);
    }
    encoded
}

/// The msgpack writes of one frame, over a buffer whose writes cannot fail;
/// every length is checked against msgpack's 32-bit range before it is
/// written.
struct Encoder(ByteBuf);

/// `n` as a msgpack length, refused past 32 bits.
fn length(n: usize, at: &'static str) -> Result<u32, ReplCodecError> {
    u32::try_from(n).map_err(|_| ReplCodecError::TooLong { at, len: n })
}

impl Encoder {
    fn array(&mut self, len: usize, at: &'static str) -> Result<(), ReplCodecError> {
        let Ok(_) = encode::write_array_len(&mut self.0, length(len, at)?);
        Ok(())
    }

    fn uint(&mut self, v: u64) {
        let Ok(_) = encode::write_uint(&mut self.0, v);
    }

    fn sint(&mut self, v: i64) {
        let Ok(_) = encode::write_sint(&mut self.0, v);
    }

    fn str(&mut self, s: &str, at: &'static str) -> Result<(), ReplCodecError> {
        length(s.len(), at)?;
        let Ok(()) = encode::write_str(&mut self.0, s);
        Ok(())
    }

    fn bin(&mut self, b: &[u8], at: &'static str) -> Result<(), ReplCodecError> {
        length(b.len(), at)?;
        let Ok(()) = encode::write_bin(&mut self.0, b);
        Ok(())
    }

    fn nil(&mut self) {
        let Ok(()) = encode::write_nil(&mut self.0);
    }

    /// A `str`, or `nil` for `None`.
    fn opt_str(&mut self, v: Option<&str>, at: &'static str) -> Result<(), ReplCodecError> {
        match v {
            Some(v) => self.str(v, at),
            None => {
                self.nil();
                Ok(())
            }
        }
    }

    fn bool(&mut self, v: bool) {
        let Ok(()) = encode::write_bool(&mut self.0, v);
    }

    fn frame(&mut self, frame: &Frame) -> Result<(), ReplCodecError> {
        match frame {
            Frame::PullRequest { proto_ver, caller, server, identity, partition, since } => {
                self.array(8, "PullRequest")?;
                self.uint(tag::PULL_REQUEST);
                self.uint(u64::from(*proto_ver));
                self.str(caller, "caller")?;
                self.opt_str(identity.as_deref(), "identity")?;
                self.uint(u64::from(partition.as_u8()));
                self.uint(since.gen);
                self.uint(since.counter);
                self.str(server, "server")?;
            }
            Frame::Data {
                at,
                op,
                partition,
                call_ref,
                call_gen,
                call_bgen,
                body_ttl_ms,
                origin_now_ms,
                indexes,
                body,
                answered,
                incarnation,
                discharged,
            } => {
                self.array(15, "Data")?;
                self.uint(tag::DATA);
                self.uint(at.gen);
                self.uint(at.counter);
                self.uint(u64::from(op.as_u8()));
                self.uint(u64::from(partition.as_u8()));
                self.str(call_ref, "call_ref")?;
                self.sint(*call_gen);
                self.sint(*call_bgen);
                self.sint(*body_ttl_ms);
                self.sint(*origin_now_ms);
                self.array(indexes.len(), "indexes")?;
                for idx in indexes {
                    self.str(idx, "indexes[]")?;
                }
                match body {
                    Some(bytes) => self.bin(bytes, "body")?,
                    None => self.nil(),
                }
                self.bool(*answered);
                self.opt_str(incarnation.as_deref(), "incarnation")?;
                self.bool(*discharged);
            }
            Frame::Noop { at, router_age_ms } => {
                self.array(4, "Noop")?;
                self.uint(tag::NOOP);
                self.uint(at.gen);
                self.uint(at.counter);
                self.uint(*router_age_ms);
            }
            Frame::ResetToBootstrap { reason } => {
                self.array(2, "ResetToBootstrap")?;
                self.uint(tag::RESET_TO_BOOTSTRAP);
                self.str(reason, "reason")?;
            }
            Frame::Position { at } => {
                self.array(3, "Position")?;
                self.uint(tag::POSITION);
                self.uint(at.gen);
                self.uint(at.counter);
            }
            Frame::ReplicaRefused { at, call_ref, incarnation } => {
                self.array(5, "ReplicaRefused")?;
                self.uint(tag::REPLICA_REFUSED);
                self.uint(at.gen);
                self.uint(at.counter);
                self.str(call_ref, "call_ref")?;
                self.opt_str(incarnation.as_deref(), "incarnation")?;
            }
            Frame::StreamRefused { proto_ver, reason } => {
                self.array(3, "StreamRefused")?;
                self.uint(tag::STREAM_REFUSED);
                self.uint(u64::from(*proto_ver));
                self.str(reason, "reason")?;
            }
        }
        Ok(())
    }
}

// --- decode ----------------------------------------------------------------

/// Decode a single frame from a complete byte slice.
///
/// `bytes` must hold exactly one frame (length-prefix framing in
/// [`crate::framing`] is what splits a stream into these slices). Trailing
/// bytes after a complete frame are ignored — the array-len/element contract is
/// self-delimiting.
pub fn decode_frame(bytes: &[u8]) -> Result<Frame, ReplCodecError> {
    let mut rd: &[u8] = bytes;
    let len = read_array_len(&mut rd, "frame")?;
    if len == 0 {
        return Err(ReplCodecError::MalformedArray("empty array, no tag element".into()));
    }
    let tag = read_u64(&mut rd, "tag")?;
    match tag {
        tag::PULL_REQUEST => decode_pull_request(&mut rd, len),
        tag::DATA => decode_data(&mut rd, len),
        tag::NOOP => decode_noop(&mut rd, len),
        tag::RESET_TO_BOOTSTRAP => decode_reset(&mut rd, len),
        tag::POSITION => decode_position(&mut rd, len),
        tag::REPLICA_REFUSED => decode_replica_refused(&mut rd, len),
        tag::STREAM_REFUSED => decode_stream_refused(&mut rd, len),
        other => Err(ReplCodecError::UnknownTag(other)),
    }
}

fn expect_len(got: u32, want: u32, frame: &'static str) -> Result<(), ReplCodecError> {
    if got != want {
        return Err(ReplCodecError::MalformedArray(format!(
            "{frame} expects array len {want}, got {got}"
        )));
    }
    Ok(())
}

/// A `PullRequest` of 8 elements, the 7 of a v9 one with no `server`, or the
/// 6 of a v4 one with no `identity` either: a server reads an older peer's
/// version to refuse it.
fn decode_pull_request(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    if len != 6 && len != 7 {
        expect_len(len, 8, "PullRequest")?;
    }
    let proto_ver = read_u16(rd, "proto_ver")?;
    let caller = read_str(rd, "caller")?;
    let identity = if len >= 7 { read_opt_str(rd, "identity")? } else { None };
    let partition = Partition::from_u8(read_u8(rd, "partition")?)?;
    let since_gen = read_u64(rd, "since_gen")?;
    let since_counter = read_u64(rd, "since_counter")?;
    let server = if len == 8 { read_str(rd, "server")? } else { String::new() };
    Ok(Frame::PullRequest {
        proto_ver,
        caller,
        server,
        identity,
        partition,
        since: Watermark::new(since_gen, since_counter),
    })
}

fn decode_data(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    expect_len(len, 15, "Data")?;
    let gen = read_u64(rd, "gen")?;
    let counter = read_u64(rd, "counter")?;
    let op = Op::from_u8(read_u8(rd, "op")?)?;
    let partition = Partition::from_u8(read_u8(rd, "partition")?)?;
    let call_ref = read_str(rd, "call_ref")?;
    let call_gen = read_i64(rd, "call_gen")?;
    let call_bgen = read_i64(rd, "call_bgen")?;
    let body_ttl_ms = read_i64(rd, "body_ttl_ms")?;
    let origin_now_ms = read_i64(rd, "origin_now_ms")?;
    let idx_len = read_array_len(rd, "indexes")?;
    // Clamp the pre-allocation to the bytes still in the buffer: every msgpack
    // element costs >= 1 byte, so a legitimate count can never exceed `rd.len()`.
    // A hostile/desynced Array32 count (up to u32::MAX) therefore cannot force a
    // multi-GB allocation; a genuinely truncated frame still errors in the loop.
    let mut indexes = Vec::with_capacity((idx_len as usize).min(rd.len()));
    for _ in 0..idx_len {
        indexes.push(read_str(rd, "indexes[]")?);
    }
    let body = read_opt_bin(rd, "body")?;
    let answered = read_bool(rd, "answered")?;
    let incarnation = read_opt_str(rd, "incarnation")?;
    let discharged = read_bool(rd, "discharged")?;
    Ok(Frame::Data {
        at: Watermark::new(gen, counter),
        op,
        partition,
        call_ref,
        call_gen,
        call_bgen,
        body_ttl_ms,
        origin_now_ms,
        indexes,
        body,
        answered,
        incarnation,
        discharged,
    })
}

fn decode_noop(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    expect_len(len, 4, "Noop")?;
    let gen = read_u64(rd, "gen")?;
    let counter = read_u64(rd, "counter")?;
    let router_age_ms = read_u64(rd, "router_age_ms")?;
    Ok(Frame::Noop { at: Watermark::new(gen, counter), router_age_ms })
}

fn decode_position(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    expect_len(len, 3, "Position")?;
    let gen = read_u64(rd, "gen")?;
    let counter = read_u64(rd, "counter")?;
    Ok(Frame::Position { at: Watermark::new(gen, counter) })
}

fn decode_replica_refused(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    expect_len(len, 5, "ReplicaRefused")?;
    let gen = read_u64(rd, "gen")?;
    let counter = read_u64(rd, "counter")?;
    let call_ref = read_str(rd, "call_ref")?;
    let incarnation = read_opt_str(rd, "incarnation")?;
    Ok(Frame::ReplicaRefused { at: Watermark::new(gen, counter), call_ref, incarnation })
}

fn decode_stream_refused(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    expect_len(len, 3, "StreamRefused")?;
    let proto_ver = read_u16(rd, "proto_ver")?;
    let reason = read_str(rd, "reason")?;
    Ok(Frame::StreamRefused { proto_ver, reason })
}

fn decode_reset(rd: &mut &[u8], len: u32) -> Result<Frame, ReplCodecError> {
    expect_len(len, 2, "ResetToBootstrap")?;
    let reason = read_str(rd, "reason")?;
    Ok(Frame::ResetToBootstrap { reason })
}

// --- low-level readers over a `&mut &[u8]` cursor --------------------------
//
// `&[u8]` implements `rmp::RmpRead`, advancing the cursor as it consumes. We
// map its two error families to our typed `Truncated` / `Type` errors so no
// path can panic.

fn map_vre(e: ValueReadError, at: &'static str) -> ReplCodecError {
    match e {
        ValueReadError::InvalidMarkerRead(_) | ValueReadError::InvalidDataRead(_) => {
            ReplCodecError::Truncated(format!("at {at}"))
        }
        ValueReadError::TypeMismatch(m) => {
            ReplCodecError::Type { at, detail: format!("unexpected marker {m:?}") }
        }
    }
}

fn map_nvre(e: NumValueReadError, at: &'static str) -> ReplCodecError {
    match e {
        NumValueReadError::InvalidMarkerRead(_) | NumValueReadError::InvalidDataRead(_) => {
            ReplCodecError::Truncated(format!("at {at}"))
        }
        NumValueReadError::TypeMismatch(m) => {
            ReplCodecError::Type { at, detail: format!("unexpected marker {m:?}") }
        }
        NumValueReadError::OutOfRange => {
            ReplCodecError::Type { at, detail: "integer out of range".into() }
        }
    }
}

fn read_array_len(rd: &mut &[u8], at: &'static str) -> Result<u32, ReplCodecError> {
    decode::read_array_len(rd).map_err(|e| map_vre(e, at))
}

fn read_u64(rd: &mut &[u8], at: &'static str) -> Result<u64, ReplCodecError> {
    decode::read_int(rd).map_err(|e| map_nvre(e, at))
}

fn read_u16(rd: &mut &[u8], at: &'static str) -> Result<u16, ReplCodecError> {
    decode::read_int(rd).map_err(|e| map_nvre(e, at))
}

fn read_u8(rd: &mut &[u8], at: &'static str) -> Result<u8, ReplCodecError> {
    decode::read_int(rd).map_err(|e| map_nvre(e, at))
}

fn read_i64(rd: &mut &[u8], at: &'static str) -> Result<i64, ReplCodecError> {
    decode::read_int(rd).map_err(|e| map_nvre(e, at))
}

fn read_bool(rd: &mut &[u8], at: &'static str) -> Result<bool, ReplCodecError> {
    decode::read_bool(rd).map_err(|e| map_vre(e, at))
}

/// Read a msgpack `str`: read its length marker, then split that many bytes off
/// the cursor and validate UTF-8.
fn read_str(rd: &mut &[u8], at: &'static str) -> Result<String, ReplCodecError> {
    let n = decode::read_str_len(rd).map_err(|e| map_vre(e, at))? as usize;
    let raw = take(rd, n, at)?;
    String::from_utf8(raw.to_vec()).map_err(|_| ReplCodecError::Utf8 { at })
}

/// Read a msgpack `str` (→ `Some`) or `nil` (→ `None`).
fn read_opt_str(rd: &mut &[u8], at: &'static str) -> Result<Option<String>, ReplCodecError> {
    if rd.first() == Some(&Marker::Null.to_u8()) {
        take(rd, 1, at)?;
        return Ok(None);
    }
    read_str(rd, at).map(Some)
}

/// Read a msgpack `bin` (→ `Some`) or `nil` (→ `None`). Peeks the marker so a
/// `nil` is distinguished from an empty `bin` (`Some(empty)`).
fn read_opt_bin(rd: &mut &[u8], at: &'static str) -> Result<Option<Arc<[u8]>>, ReplCodecError> {
    // Peek the marker without consuming more than it.
    let marker = decode::read_marker(rd).map_err(|e| match e {
        rmp::decode::MarkerReadError(_) => ReplCodecError::Truncated(format!("at {at} (marker)")),
    })?;
    match marker {
        Marker::Null => Ok(None),
        Marker::Bin8 => {
            let [n] = take_array(rd, at)?;
            Ok(Some(read_bin_body(rd, usize::from(n), at)?))
        }
        Marker::Bin16 => {
            let n = u16::from_be_bytes(take_array(rd, at)?);
            Ok(Some(read_bin_body(rd, usize::from(n), at)?))
        }
        Marker::Bin32 => {
            let n = u32::from_be_bytes(take_array(rd, at)?) as usize;
            Ok(Some(read_bin_body(rd, n, at)?))
        }
        other => Err(ReplCodecError::Type {
            at,
            detail: format!("expected bin or nil, got marker {other:?}"),
        }),
    }
}

fn read_bin_body(rd: &mut &[u8], n: usize, at: &'static str) -> Result<Arc<[u8]>, ReplCodecError> {
    let raw = take(rd, n, at)?;
    Ok(Arc::from(raw))
}

/// Split `n` bytes off the front of the cursor, advancing it. Errors (does not
/// panic) if fewer than `n` remain.
fn take<'a>(rd: &mut &'a [u8], n: usize, at: &'static str) -> Result<&'a [u8], ReplCodecError> {
    let Some((head, tail)) = rd.split_at_checked(n) else {
        return Err(ReplCodecError::Truncated(format!(
            "at {at}: need {n} bytes, have {}",
            rd.len()
        )));
    };
    *rd = tail;
    Ok(head)
}

/// Split `N` bytes off the front of the cursor as an array.
fn take_array<const N: usize>(rd: &mut &[u8], at: &'static str) -> Result<[u8; N], ReplCodecError> {
    let Some((head, tail)) = rd.split_first_chunk::<N>() else {
        return Err(ReplCodecError::Truncated(format!(
            "at {at}: need {N} bytes, have {}",
            rd.len()
        )));
    };
    *rd = tail;
    Ok(*head)
}
