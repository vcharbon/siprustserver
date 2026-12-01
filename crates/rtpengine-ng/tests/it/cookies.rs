//! Cookies: one instance never mints one twice, two instances or two boots
//! never mint the same, and the retry table hands a cookie again only to an
//! equal request on the same slot.

use std::collections::BTreeSet;

use rtpengine_ng::{CookieMint, RetryTable, Side, Slot};

#[test]
fn a_mint_never_gives_a_cookie_twice_and_two_instances_or_boots_never_share_one() {
    let mut a = CookieMint::new("node-a", 7);
    let mut a_rebooted = CookieMint::new("node-a", 8);
    let mut b = CookieMint::new("node-b", 7);
    let mut seen = BTreeSet::new();
    for _ in 0..1_000 {
        for mint in [&mut a, &mut a_rebooted, &mut b] {
            assert!(seen.insert(mint.mint().as_str().to_owned()));
        }
    }
}

#[test]
fn a_cookie_is_printable_and_short_whatever_the_tag() {
    let mut mint = CookieMint::new("a tag with spaces and ünïcode that runs very long", u64::MAX);
    let cookie = mint.mint();
    assert!(cookie.as_str().bytes().all(|b| b.is_ascii_graphic()), "{cookie:?}");
    assert!(cookie.as_str().len() <= 64, "{cookie:?}");
    assert_eq!(cookie.as_str(), "atagwithspacesan.ffffffffffffffff.1");
}

#[test]
fn a_retry_of_an_equal_request_gets_its_cookie_again() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(16);
    let first = table.cookie("s1", Slot::Far(Side::Callee), b"A", &mut mint);
    let retry = table.cookie("s1", Slot::Far(Side::Callee), b"A", &mut mint);
    assert_eq!(first, retry);
}

#[test]
fn a_b_a_on_one_side_mints_three_cookies() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(16);
    let slot = Slot::Far(Side::Caller);
    let cookies = [b"A", b"B", b"A"].map(|body| table.cookie("s1", slot, body, &mut mint));
    let distinct: BTreeSet<_> = cookies.iter().collect();
    assert_eq!(distinct.len(), 3, "{cookies:?}");
}

#[test]
fn equal_bodies_on_other_slots_or_sessions_get_cookies_of_their_own() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(16);
    let caller = table.cookie("s1", Slot::Far(Side::Caller), b"A", &mut mint);
    let callee = table.cookie("s1", Slot::Far(Side::Callee), b"A", &mut mint);
    let other = table.cookie("s2", Slot::Far(Side::Caller), b"A", &mut mint);
    assert_eq!(BTreeSet::from([&caller, &callee, &other]).len(), 3);
}

#[test]
fn a_settled_command_repeated_is_a_new_one() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(16);
    let slot = Slot::Far(Side::Callee);
    let first = table.cookie("s1", slot, b"A", &mut mint);
    table.settle("s1", slot, &first);
    assert!(table.is_empty());
    assert_ne!(table.cookie("s1", slot, b"A", &mut mint), first);
}

#[test]
fn settling_an_older_cookie_leaves_the_newer_command_held() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(16);
    let slot = Slot::Far(Side::Callee);
    let a = table.cookie("s1", slot, b"A", &mut mint);
    let b = table.cookie("s1", slot, b"B", &mut mint);
    table.settle("s1", slot, &a);
    assert_eq!(table.cookie("s1", slot, b"B", &mut mint), b);
}

#[test]
fn a_session_forgotten_has_no_entry_left() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(16);
    let a = table.cookie("s1", Slot::Far(Side::Caller), b"A", &mut mint);
    table.cookie("s1", Slot::Release, b"R", &mut mint);
    table.cookie("s2", Slot::Release, b"R", &mut mint);
    table.forget("s1");
    assert_eq!(table.len(), 1);
    assert_ne!(table.cookie("s1", Slot::Far(Side::Caller), b"A", &mut mint), a);
}

#[test]
fn the_table_holds_at_most_its_bound() {
    let mut mint = CookieMint::new("n", 1);
    let mut table = RetryTable::new(3);
    for session in ["s1", "s2", "s3", "s4", "s5"] {
        table.cookie(session, Slot::Release, b"R", &mut mint);
    }
    assert_eq!(table.len(), 3);
}
