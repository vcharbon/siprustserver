//! The reader's values, its refusals of what BEP 3 does not allow, its
//! bounds, and the values it passes over.

use rtpengine_ng::bencode::{
    decode, decode_passing, decode_passing_within, DecodeError, Passed, Value, MAX_DEPTH,
    MAX_INPUT, MAX_ITEMS,
};

#[test]
fn each_kind_of_value_reads_as_written() {
    assert_eq!(decode(b"i42e"), Ok(Value::Int(42)));
    assert_eq!(decode(b"i-7e"), Ok(Value::Int(-7)));
    assert_eq!(decode(b"i0e"), Ok(Value::Int(0)));
    assert_eq!(decode(b"4:spam"), Ok(Value::Bytes(b"spam")));
    assert_eq!(decode(b"0:"), Ok(Value::Bytes(b"")));
    let list = decode(b"l4:spami3ee").unwrap();
    assert_eq!(list.as_list(), Some(&[Value::Bytes(b"spam"), Value::Int(3)][..]));
    let dict = decode(b"d3:cow3:moo4:spami9ee").unwrap();
    let dict = dict.as_dict().unwrap();
    assert_eq!(dict.get("cow").and_then(Value::as_text), Some("moo"));
    assert_eq!(dict.get("spam").and_then(Value::as_int), Some(9));
    assert_eq!(dict.get("absent"), None);
}

#[test]
fn integers_at_the_ends_of_i64_read_and_past_them_are_refused() {
    assert_eq!(decode(b"i9223372036854775807e"), Ok(Value::Int(i64::MAX)));
    assert_eq!(decode(b"i-9223372036854775808e"), Ok(Value::Int(i64::MIN)));
    assert_eq!(decode(b"i9223372036854775808e"), Err(DecodeError::Integer(0)));
    assert_eq!(decode(b"i-9223372036854775809e"), Err(DecodeError::Integer(0)));
}

#[test]
fn integers_bep_3_forbids_are_refused() {
    for refused in [&b"i-0e"[..], b"i03e", b"ie", b"i-e", b"i1x", b"i+1e", b"i 1e"] {
        assert_eq!(decode(refused), Err(DecodeError::Integer(0)), "{refused:?}");
    }
}

#[test]
fn a_string_length_with_a_leading_zero_or_no_colon_is_refused() {
    assert_eq!(decode(b"03:abc"), Err(DecodeError::Length(0)));
    assert_eq!(decode(b"3abc"), Err(DecodeError::Length(0)));
}

#[test]
fn a_huge_declared_length_on_short_input_is_refused_before_any_slice() {
    assert_eq!(decode(b"99999999999999999999:x"), Err(DecodeError::StringPastEnd(0)));
    assert_eq!(decode(b"5:abc"), Err(DecodeError::StringPastEnd(0)));
    assert_eq!(decode(b"999999999999999999999:x"), Err(DecodeError::Length(0)));
}

#[test]
fn a_repeated_key_is_refused_and_unsorted_keys_are_read() {
    assert_eq!(decode(b"d1:ai1e1:ai2ee"), Err(DecodeError::DuplicateKey(7)));
    let unsorted = decode(b"d1:bi1e1:ai2ee").unwrap();
    let keys: Vec<&[u8]> = unsorted.as_dict().unwrap().entries().iter().map(|(k, _)| *k).collect();
    assert_eq!(keys, vec![&b"b"[..], b"a"]);
}

#[test]
fn a_key_that_is_no_string_is_refused() {
    assert_eq!(decode(b"di1ei2ee"), Err(DecodeError::KeyNotString(1)));
}

#[test]
fn input_ending_inside_a_value_is_truncated() {
    for truncated in [&b""[..], b"i12", b"l", b"li1e", b"d", b"d1:a", b"d1:ai1e"] {
        assert_eq!(decode(truncated), Err(DecodeError::Truncated), "{truncated:?}");
    }
}

#[test]
fn bytes_after_the_value_are_refused() {
    assert_eq!(decode(b"i1eXYZ"), Err(DecodeError::Trailing(3)));
}

#[test]
fn a_byte_that_starts_no_value_is_refused() {
    assert_eq!(decode(b"x"), Err(DecodeError::Unexpected(0)));
    assert_eq!(decode(b"l-e"), Err(DecodeError::Unexpected(1)));
}

#[test]
fn nesting_reads_to_the_depth_bound_and_no_deeper() {
    let nested = |depth: usize| {
        let mut input = "l".repeat(depth).into_bytes();
        input.extend("e".repeat(depth).bytes());
        input
    };
    assert!(decode(&nested(MAX_DEPTH)).is_ok());
    assert!(matches!(decode(&nested(MAX_DEPTH + 1)), Err(DecodeError::TooDeep(_))));
    assert!(matches!(decode(&nested(30_000)), Err(DecodeError::TooDeep(_))));
}

#[test]
fn values_read_to_the_item_bound_and_no_more() {
    let list = |items: usize| {
        let mut input = b"l".to_vec();
        input.extend("i0e".repeat(items).bytes());
        input.push(b'e');
        input
    };
    assert!(decode(&list(MAX_ITEMS - 1)).is_ok());
    assert_eq!(decode(&list(MAX_ITEMS)), Err(DecodeError::TooManyItems));
}

#[test]
fn input_over_one_datagram_is_refused_unread() {
    let long = vec![b'i'; MAX_INPUT + 1];
    assert_eq!(decode(&long), Err(DecodeError::TooLong(MAX_INPUT + 1)));
}

fn many(items: usize) -> String {
    format!("l{}e", "i0e".repeat(items))
}

#[test]
fn a_passed_value_is_read_for_its_form_and_counts_no_value() {
    let input = format!("d3:big{}6:result2:oke", many(MAX_ITEMS));
    assert_eq!(decode(input.as_bytes()), Err(DecodeError::TooManyItems));
    let read = decode_passing(input.as_bytes(), &["big"]).unwrap();
    let dict = read.as_dict().unwrap();
    assert_eq!(dict.get("big"), Some(&Value::Passed(Passed::List)));
    assert_eq!(dict.get("result").and_then(Value::as_text), Some("ok"));
}

#[test]
fn a_passed_value_out_of_form_or_too_deep_is_refused_as_any_value_is() {
    let deep = format!("d3:big{}{}e", "l".repeat(MAX_DEPTH), "e".repeat(MAX_DEPTH));
    assert!(matches!(decode_passing(deep.as_bytes(), &["big"]), Err(DecodeError::TooDeep(_))));
    let cases = [
        ("d4:SSRCdi1ei2eee", DecodeError::KeyNotString(8)),
        ("d4:SSRCd1:aee", DecodeError::Unexpected(11)),
        ("d4:SSRCli1ee", DecodeError::Truncated),
        ("d4:SSRCl9:aee", DecodeError::StringPastEnd(8)),
    ];
    for (input, refused) in cases {
        assert_eq!(decode_passing(input.as_bytes(), &["SSRC"]), Err(refused), "{input}");
    }
}

#[test]
fn only_the_outermost_dictionarys_keys_are_passed() {
    let input = format!("d5:outerd3:big{}ee", many(MAX_ITEMS));
    assert_eq!(decode_passing(input.as_bytes(), &["big"]), Err(DecodeError::TooManyItems));
    assert_eq!(decode_passing(b"l3:bige", &["big"]), decode(b"l3:bige"));
}

/// A key passed within is passed at every depth but the outermost, whose own are
/// named apart.
#[test]
fn a_key_passed_within_is_passed_in_every_inner_dictionary() {
    let big = many(MAX_ITEMS);
    let input = format!("d3:bigi7e5:outerd3:big{big}4:restld3:big{big}eeee");
    assert_eq!(decode(input.as_bytes()), Err(DecodeError::TooManyItems));
    let read = decode_passing_within(input.as_bytes(), &[], &["big"]).unwrap();
    let dict = read.as_dict().unwrap();
    assert_eq!(dict.get("big"), Some(&Value::Int(7)));
    let outer = dict.get("outer").and_then(Value::as_dict).unwrap();
    assert_eq!(outer.get("big"), Some(&Value::Passed(Passed::List)));
    let rest = outer.get("rest").and_then(Value::as_list).unwrap();
    assert_eq!(rest[0].as_dict().unwrap().get("big"), Some(&Value::Passed(Passed::List)));
    let odd = decode_passing_within(b"d5:outerd3:bigli1eeee", &[], &["big"]);
    assert!(odd.is_ok(), "{odd:?}");
    let cut = decode_passing_within(b"d5:outerd3:bigli1ee", &[], &["big"]);
    assert_eq!(cut, Err(DecodeError::Truncated));
}
