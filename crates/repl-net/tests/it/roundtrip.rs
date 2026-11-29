//! Round-trip, error-path, framing, and watermark-ordering tests for the
//! replication wire layer. They prove encode→decode is
//! identity for every frame variant and that every malformed input is a typed
//! error, not a panic.

use std::sync::Arc;

use repl_net::codec::ReplCodecError;
use repl_net::framing::ReplFramingError;
use repl_net::{
    decode_frame, encode_frame, frame_with_len_prefix, try_read_framed, Frame, Op, Partition,
    Watermark, MAX_FRAME_LEN,
};

fn enc(f: &Frame) -> Vec<u8> {
    encode_frame(f).expect("the frame encodes")
}

fn wrap(payload: &[u8]) -> Vec<u8> {
    frame_with_len_prefix(payload).expect("the payload fits a frame")
}

fn assert_roundtrip(f: &Frame) {
    let bytes = enc(f);
    let back = decode_frame(&bytes).expect("decode should succeed");
    assert_eq!(*f, back, "round-trip mismatch for {f:?}");
    // Byte-determinism: encoding twice yields identical bytes.
    let bytes2 = enc(f);
    assert_eq!(bytes, bytes2, "encode is not deterministic for {f:?}");
}

// --- round-trip: every variant + edge cases --------------------------------

#[test]
fn roundtrip_pull_request_backup_tail() {
    assert_roundtrip(&Frame::PullRequest {
        proto_ver: 1,
        caller: "worker-3".into(),
        server: "worker-1".into(),
        identity: Some("pod-uid-3".into()),
        partition: Partition::Bak,
        since: Watermark::new(7, 42),
    });
}

#[test]
fn roundtrip_pull_request_reclaim_bootstrap_empty_caller() {
    // `since == (0,0)` is the implicit bootstrap-then-tail request.
    assert_roundtrip(&Frame::PullRequest {
        proto_ver: u16::MAX,
        caller: String::new(),
        server: String::new(),
        identity: None,
        partition: Partition::Pri,
        since: Watermark::new(0, 0),
    });
}

#[test]
fn roundtrip_data_body_some_multi_index() {
    assert_roundtrip(&Frame::Data {
        at: Watermark::new(3, 9),
        op: Op::Put,
        partition: Partition::Bak,
        call_ref: "pri1|callid|fromtag".into(),
        call_gen: 17,
        call_bgen: 5,
        body_ttl_ms: 30_000,
        origin_now_ms: 0,
        indexes: vec!["idx:a".into(), "idx:b".into(), "idx:c".into()],
        body: Some(Arc::from(&b"\x00\x01\x02encoded-call\xff"[..])),
        answered: false,
        incarnation: Some("pri1|callid|fromtag#n1".into()),
        discharged: false,
    });
}

#[test]
fn roundtrip_data_body_none_delete_negatives() {
    // delete → body None, its answered statement set; negative call_gen / call_bgen / body_ttl_ms (i64 wire).
    assert_roundtrip(&Frame::Data {
        at: Watermark::new(0, 0),
        op: Op::Delete,
        partition: Partition::Pri,
        call_ref: String::new(),
        call_gen: -1,
        call_bgen: -7,
        body_ttl_ms: i64::MIN,
        origin_now_ms: 0,
        indexes: vec![],
        body: None,
        answered: true,
        incarnation: None,
        discharged: true,
    });
}

#[test]
fn roundtrip_data_empty_body_is_some_not_none() {
    // An empty bin must round-trip as Some(empty), distinct from None.
    let f = Frame::Data {
        at: Watermark::new(1, 1),
        op: Op::Put,
        partition: Partition::Pri,
        call_ref: "x".into(),
        call_gen: 0,
        call_bgen: 0,
        body_ttl_ms: 0,
        origin_now_ms: 0,
        indexes: vec!["only".into()],
        body: Some(Arc::from(&[][..])),
        answered: false,
        incarnation: Some(String::new()),
        discharged: false,
    };
    assert_roundtrip(&f);
    if let Frame::Data { body, .. } = decode_frame(&enc(&f)).unwrap() {
        assert_eq!(body, Some(Arc::from(&[][..])));
    } else {
        panic!("expected Data");
    }
}

#[test]
fn roundtrip_data_large_body() {
    let big: Vec<u8> = (0..50_000u32).map(|i| i as u8).collect();
    assert_roundtrip(&Frame::Data {
        at: Watermark::new(u64::MAX, 0),
        op: Op::Put,
        partition: Partition::Bak,
        call_ref: "big".into(),
        call_gen: i64::MAX,
        call_bgen: i64::MIN,
        body_ttl_ms: i64::MAX,
        origin_now_ms: 0,
        indexes: vec![String::new()], // empty-string index
        body: Some(Arc::from(big.as_slice())),
        answered: false,
        incarnation: None,
        discharged: false,
    });
}

#[test]
fn roundtrip_noop() {
    assert_roundtrip(&Frame::noop(Watermark::new(5, 0)));
    assert_roundtrip(&Frame::Noop { at: Watermark::new(5, 0), router_age_ms: 12_345 });
}

#[test]
fn roundtrip_position() {
    assert_roundtrip(&Frame::Position { at: Watermark::new(7, 41) });
    assert_roundtrip(&Frame::Position { at: Watermark::new(0, 0) });
}

#[test]
fn roundtrip_replica_refused() {
    assert_roundtrip(&Frame::ReplicaRefused {
        at: Watermark::new(3, 9),
        call_ref: "w0|c|t".into(),
        incarnation: Some("w0#7".into()),
    });
    assert_roundtrip(&Frame::ReplicaRefused {
        at: Watermark::new(3, 9),
        call_ref: "w0|c|t".into(),
        incarnation: None,
    });
}

#[test]
fn roundtrip_stream_refused() {
    let reason = "this server speaks protocol 4".to_string();
    assert_roundtrip(&Frame::StreamRefused { proto_ver: repl_net::PROTO_VER, reason });
}

#[test]
fn roundtrip_reset_to_bootstrap() {
    assert_roundtrip(&Frame::ResetToBootstrap { reason: "since fell off compacted tail".into() });
    assert_roundtrip(&Frame::ResetToBootstrap { reason: String::new() });
}

// --- error paths: no panic, typed error ------------------------------------

#[test]
fn err_unknown_tag() {
    // [9, ...] — tag 9 is not one of the known frame tags.
    let mut bytes = Vec::new();
    rmp::encode::write_array_len(&mut bytes, 2).unwrap();
    rmp::encode::write_uint(&mut bytes, 9).unwrap();
    rmp::encode::write_uint(&mut bytes, 0).unwrap();
    match decode_frame(&bytes) {
        Err(ReplCodecError::UnknownTag(9)) => {}
        other => panic!("expected UnknownTag(9), got {other:?}"),
    }
}

#[test]
fn err_unknown_enum_discriminant_partition() {
    // PullRequest with partition = 7.
    let mut bytes = Vec::new();
    rmp::encode::write_array_len(&mut bytes, 7).unwrap();
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // tag PullRequest
    rmp::encode::write_uint(&mut bytes, 1).unwrap(); // proto_ver
    rmp::encode::write_str(&mut bytes, "w").unwrap(); // caller
    rmp::encode::write_nil(&mut bytes).unwrap(); // identity
    rmp::encode::write_uint(&mut bytes, 7).unwrap(); // partition = 7 (invalid)
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // since_gen
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // since_counter
    match decode_frame(&bytes) {
        Err(ReplCodecError::UnknownDiscriminant { field: "Partition", value: 7 }) => {}
        other => panic!("expected UnknownDiscriminant Partition 7, got {other:?}"),
    }
}

/// A v4 peer's 6-element `PullRequest` decodes with no identity, so a server
/// reads its version to refuse it.
#[test]
fn a_v4_pull_request_decodes_for_its_refusal() {
    let mut bytes = Vec::new();
    rmp::encode::write_array_len(&mut bytes, 6).unwrap();
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // tag PullRequest
    rmp::encode::write_uint(&mut bytes, 4).unwrap(); // proto_ver
    rmp::encode::write_str(&mut bytes, "w").unwrap(); // caller
    rmp::encode::write_uint(&mut bytes, 1).unwrap(); // partition
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // since_gen
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // since_counter
    let Ok(Frame::PullRequest { proto_ver: 4, identity: None, .. }) = decode_frame(&bytes) else {
        panic!("a v4 PullRequest decodes: {:?}", decode_frame(&bytes));
    };
}

#[test]
fn a_v9_pull_request_naming_no_server_decodes_for_its_refusal() {
    let mut bytes = Vec::new();
    rmp::encode::write_array_len(&mut bytes, 7).unwrap();
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // tag PullRequest
    rmp::encode::write_uint(&mut bytes, 9).unwrap(); // proto_ver
    rmp::encode::write_str(&mut bytes, "w").unwrap(); // caller
    rmp::encode::write_nil(&mut bytes).unwrap(); // identity
    rmp::encode::write_uint(&mut bytes, 1).unwrap(); // partition
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // since_gen
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // since_counter
    let Ok(Frame::PullRequest { proto_ver: 9, server, .. }) = decode_frame(&bytes) else {
        panic!("a v9 PullRequest decodes: {:?}", decode_frame(&bytes));
    };
    assert!(server.is_empty(), "it names no server");
}

#[test]
fn err_unknown_enum_discriminant_op() {
    // Data with op = 5.
    let mut bytes = Vec::new();
    rmp::encode::write_array_len(&mut bytes, 15).unwrap();
    rmp::encode::write_uint(&mut bytes, 1).unwrap(); // tag Data
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // gen
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // counter
    rmp::encode::write_uint(&mut bytes, 5).unwrap(); // op = 5 (invalid)
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // partition
    rmp::encode::write_str(&mut bytes, "r").unwrap(); // call_ref
    rmp::encode::write_sint(&mut bytes, 0).unwrap(); // call_gen (p)
    rmp::encode::write_sint(&mut bytes, 0).unwrap(); // call_bgen (b)
    rmp::encode::write_sint(&mut bytes, 0).unwrap(); // body_ttl_ms
    rmp::encode::write_sint(&mut bytes, 0).unwrap(); // origin_now_ms
    rmp::encode::write_array_len(&mut bytes, 0).unwrap(); // indexes
    rmp::encode::write_nil(&mut bytes).unwrap(); // body
    rmp::encode::write_bool(&mut bytes, false).unwrap(); // answered
    rmp::encode::write_nil(&mut bytes).unwrap(); // incarnation
    rmp::encode::write_bool(&mut bytes, false).unwrap(); // discharged
    match decode_frame(&bytes) {
        Err(ReplCodecError::UnknownDiscriminant { field: "Op", value: 5 }) => {}
        other => panic!("expected UnknownDiscriminant Op 5, got {other:?}"),
    }
}

/// A Noop of two elements, where it has four, is refused.
#[test]
fn err_wrong_array_length() {
    let mut bytes = Vec::new();
    rmp::encode::write_array_len(&mut bytes, 2).unwrap();
    rmp::encode::write_uint(&mut bytes, 2).unwrap(); // tag Noop
    rmp::encode::write_uint(&mut bytes, 0).unwrap(); // gen only
    match decode_frame(&bytes) {
        Err(ReplCodecError::MalformedArray(_)) => {}
        other => panic!("expected MalformedArray, got {other:?}"),
    }
}

#[test]
fn err_truncated_payload() {
    // Valid Data header but cut off mid-frame.
    let full = enc(&Frame::Data {
        at: Watermark::new(9, 9),
        op: Op::Put,
        partition: Partition::Bak,
        call_ref: "worker".into(),
        call_gen: 1,
        call_bgen: 0,
        body_ttl_ms: 0,
        origin_now_ms: 0,
        indexes: vec![],
        body: Some(Arc::from(&b"abc"[..])),
        answered: false,
        incarnation: None,
        discharged: false,
    });
    let truncated = &full[..full.len() - 1];
    match decode_frame(truncated) {
        Err(ReplCodecError::Truncated(_)) | Err(ReplCodecError::Type { .. }) => {}
        other => panic!("expected Truncated/Type, got {other:?}"),
    }
}

#[test]
fn err_not_an_array() {
    // A bare integer is not a frame array.
    let mut bytes = Vec::new();
    rmp::encode::write_uint(&mut bytes, 42).unwrap();
    match decode_frame(&bytes) {
        Err(ReplCodecError::Type { .. }) | Err(ReplCodecError::Truncated(_)) => {}
        other => panic!("expected Type/Truncated, got {other:?}"),
    }
}

#[test]
fn err_empty_input() {
    match decode_frame(&[]) {
        Err(ReplCodecError::Truncated(_)) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
}

// --- length-prefix framing -------------------------------------------------

#[test]
fn framing_wrap_then_read_one() {
    let payload = enc(&Frame::noop(Watermark::new(1, 2)));
    let wire = wrap(&payload);
    assert_eq!(&wire[..4], &(payload.len() as u32).to_be_bytes());

    let mut buf = wire.clone();
    let got = try_read_framed(&mut buf).unwrap().expect("one frame");
    assert_eq!(got, payload);
    assert!(buf.is_empty(), "buffer fully drained");
    // Empty buffer → None.
    assert!(try_read_framed(&mut buf).unwrap().is_none());
}

#[test]
fn framing_two_concatenated_pop_in_order() {
    let a = enc(&Frame::noop(Watermark::new(1, 0)));
    let b = enc(&Frame::ResetToBootstrap { reason: "x".into() });
    let mut buf = Vec::new();
    buf.extend_from_slice(&wrap(&a));
    buf.extend_from_slice(&wrap(&b));

    let first = try_read_framed(&mut buf).unwrap().unwrap();
    let second = try_read_framed(&mut buf).unwrap().unwrap();
    assert_eq!(first, a);
    assert_eq!(second, b);
    assert!(try_read_framed(&mut buf).unwrap().is_none());
    // Decodes back to the original frames.
    assert_eq!(decode_frame(&first).unwrap(), Frame::noop(Watermark::new(1, 0)));
}

#[test]
fn framing_partial_then_completes() {
    let payload = enc(&Frame::PullRequest {
        proto_ver: 3,
        caller: "abc".into(),
        server: "def".into(),
        identity: None,
        partition: Partition::Pri,
        since: Watermark::new(2, 2),
    });
    let wire = wrap(&payload);

    // Only the first 2 bytes of the length prefix have arrived.
    let mut buf = wire[..2].to_vec();
    assert!(try_read_framed(&mut buf).unwrap().is_none());

    // Length prefix complete, payload partially arrived.
    buf.extend_from_slice(&wire[2..6]);
    assert!(try_read_framed(&mut buf).unwrap().is_none());

    // Rest arrives → frame pops.
    buf.extend_from_slice(&wire[6..]);
    let got = try_read_framed(&mut buf).unwrap().unwrap();
    assert_eq!(got, payload);
}

#[test]
fn framing_oversized_prefix_errors() {
    // A length prefix above the cap, no payload bytes needed.
    let mut buf = (MAX_FRAME_LEN + 1).to_be_bytes().to_vec();
    match try_read_framed(&mut buf) {
        Err(ReplFramingError::Oversized { len }) => assert_eq!(len, MAX_FRAME_LEN as usize + 1),
        other => panic!("expected Oversized, got {other:?}"),
    }
    // Buffer left intact for caller inspection.
    assert_eq!(buf.len(), 4);
}

#[test]
fn framing_empty_payload_roundtrips() {
    let wire = wrap(&[]);
    assert_eq!(wire, vec![0, 0, 0, 0]);
    let mut buf = wire;
    let got = try_read_framed(&mut buf).unwrap().unwrap();
    assert!(got.is_empty());
}

#[test]
fn a_payload_past_the_frame_cap_is_refused_before_it_is_sent() {
    let payload = vec![0u8; MAX_FRAME_LEN as usize + 1];
    match frame_with_len_prefix(&payload) {
        Err(ReplFramingError::Oversized { len }) => assert_eq!(len, payload.len()),
        other => panic!("expected Oversized, got {:?}", other.map(|w| w.len())),
    }
    assert_eq!(wrap(&payload[1..]).len(), MAX_FRAME_LEN as usize + 4, "the cap itself frames");
}

// --- watermark ordering: the reboot-incarnation rule -----------------------

#[test]
fn watermark_gen_is_high_word() {
    // (1, 0) > (0, u64::MAX): a new incarnation beats any prior counter.
    assert!(Watermark::new(1, 0) > Watermark::new(0, u64::MAX));
    // Within an incarnation, counter orders.
    assert!(Watermark::new(5, 10) > Watermark::new(5, 9));
    assert!(Watermark::new(5, 9) < Watermark::new(5, 10));
    // Equality.
    assert_eq!(Watermark::new(7, 7), Watermark::new(7, 7));
    // Lexicographic, explicit.
    assert!(Watermark::new(2, 0) > Watermark::new(1, u64::MAX));
}

/// A hostile/desynced Data frame whose `indexes` array
/// advertises a huge `Array32` count with no following elements must decode to a
/// typed error WITHOUT a pathological pre-allocation. The decoder clamps its
/// `Vec::with_capacity` to the bytes actually present (each element costs >= 1
/// byte), so `u32::MAX` indexes cannot force a multi-GB allocation; the read loop
/// then errors on the first missing element.
#[test]
fn err_data_inflated_indexes_count_is_typed_error_not_oom() {
    let mut b = Vec::new();
    rmp::encode::write_array_len(&mut b, 15).unwrap(); // DATA arity
    rmp::encode::write_uint(&mut b, 1).unwrap(); // tag Data
    rmp::encode::write_uint(&mut b, 0).unwrap(); // gen
    rmp::encode::write_uint(&mut b, 0).unwrap(); // counter
    rmp::encode::write_uint(&mut b, 0).unwrap(); // op (Put)
    rmp::encode::write_uint(&mut b, 0).unwrap(); // partition (Pri)
    rmp::encode::write_str(&mut b, "r").unwrap(); // call_ref
    rmp::encode::write_sint(&mut b, 0).unwrap(); // call_gen (p)
    rmp::encode::write_sint(&mut b, 0).unwrap(); // call_bgen (b)
    rmp::encode::write_sint(&mut b, 0).unwrap(); // body_ttl_ms
    rmp::encode::write_sint(&mut b, 0).unwrap(); // origin_now_ms
    b.push(0xdd); // msgpack array32 marker
    b.extend_from_slice(&u32::MAX.to_be_bytes()); // hostile element count, no elements
    match decode_frame(&b) {
        Err(ReplCodecError::Truncated(_)) | Err(ReplCodecError::Type { .. }) => {}
        other => panic!("expected a typed Truncated/Type error, got {other:?}"),
    }
}
