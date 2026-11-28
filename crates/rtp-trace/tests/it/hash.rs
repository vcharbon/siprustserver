//! The payload hash is 64-bit FNV-1a: the vectors of the FNV reference
//! test suite (draft-eastlake-fnv, the `fnv_test_str` table) hold.

use rtp_trace::PayloadHash;

#[test]
fn the_hash_of_no_bytes_is_the_offset_basis() {
    assert_eq!(PayloadHash::of(b"").get(), 0xcbf2_9ce4_8422_2325);
}

#[test]
fn the_published_fnv1a_64_vectors_hold() {
    assert_eq!(PayloadHash::of(b"a").get(), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(PayloadHash::of(b"foobar").get(), 0x8594_4171_f739_67e8);
}

#[test]
fn one_octet_changed_changes_the_hash() {
    assert_ne!(PayloadHash::of(&[0xd5; 160]), PayloadHash::of(&[0xd5; 159]));
    let mut other = [0xd5; 160];
    other[80] = 0xd4;
    assert_ne!(PayloadHash::of(&[0xd5; 160]), PayloadHash::of(&other));
}
