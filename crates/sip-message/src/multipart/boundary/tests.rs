use insn_counter::InsnCounter;
use proptest::prelude::*;

use super::super::compose::framed;
use super::super::{entity_parts, MultipartPart};
use super::*;

#[test]
fn a_boundary_is_1_to_70_bchars_ending_in_no_space() {
    for formed in ["b", "unique-boundary-1", "a b", "'()+_,-./:=?", &"z".repeat(70)] {
        assert_eq!(Boundary::parse(formed).map(|b| b.as_str().to_string()), Ok(formed.into()));
    }
    for off_form in ["", "b ", "a;b", "a\tb", "caf\u{e9}", &"z".repeat(71)] {
        assert_eq!(
            Boundary::parse(off_form),
            Err(MultipartRefusal::BoundaryForm { boundary: off_form.to_string() })
        );
    }
}

/// The boundary the derivation spells for `number`.
fn spelled(number: u64) -> String {
    format!("boundary-{number:016x}")
}

fn text(payload: impl Into<Vec<u8>>) -> MultipartPart {
    MultipartPart::new("text/plain", payload.into())
}

fn checked(draft: &MultipartPart) -> Part {
    Part::try_from(draft).unwrap_or_else(|refused| panic!("{draft:?}: {refused}"))
}

fn derived(start: u64, drafts: &[MultipartPart]) -> String {
    let parts: Vec<Part> = drafts.iter().map(checked).collect();
    boundary_from(start, &parts).as_str().to_string()
}

/// Whether a field of `part` holds `boundary`, case aside.
fn holds(part: &Part, boundary: &Boundary) -> bool {
    let needle = boundary.as_str().to_ascii_lowercase();
    fields(part).any(|field| {
        let field = field.to_ascii_lowercase();
        memchr::memmem::find(&field, needle.as_bytes()).is_some()
    })
}

#[test]
fn a_boundary_is_25_bchars_spelling_the_start_no_part_holds() {
    assert_eq!(derived(0x1234, &[text("hello")]), "boundary-0000000000001234");
    let boundary = Boundary::derive(&[checked(&text("hello"))]);
    assert!(Boundary::parse(boundary.as_str()).is_ok());
    assert_eq!(boundary.as_str().len(), 25);
}

/// A part holding the start's boundary in any field it is framed from (its
/// type, a head line's name or value, its payload), in any case, frames
/// under the next number, and reads back.
#[test]
fn a_number_a_part_holds_is_stepped_past_in_every_field() {
    let start = 0x00c0_ffee_0000_00ff;
    let held = spelled(start);
    let holders = [
        MultipartPart::new(format!("text/plain;note={held}"), b"x".to_vec()),
        text("x").with_header(format!("--{held}"), "v"),
        text("x").with_header("X-Note", format!("see {held}--")),
        text(format!("line\r\n--{held}\r\nline")),
        text(format!("boundary-{held}")),
        text(held.to_uppercase()),
        text(held.replacen("boundary-", "BoUnDaRy-", 1)),
    ];
    for holder in holders {
        let drafts = [text("first"), holder];
        let boundary = derived(start, &drafts);
        assert_eq!(boundary, spelled(start + 1), "{drafts:?}");
        let content_type = format!("multipart/mixed;boundary={boundary}");
        let parts: Vec<Part> = drafts.iter().map(checked).collect();
        let body = framed(&content_type, &parts).expect("the parts frame and read back");
        assert_eq!(entity_parts(Some(&content_type), &[], &body), drafts);
    }
}

/// Held numbers in a row, in any order and over several parts, are all
/// stepped past, across the wrap from the largest number to zero.
#[test]
fn a_run_of_held_numbers_is_stepped_past_across_the_wrap() {
    let start = u64::MAX - 2;
    let run = |numbers: &[u64]| numbers.iter().map(|n| spelled(*n)).collect::<Vec<_>>();
    let drafts = [
        text(run(&[1, u64::MAX, 7]).join(" ")),
        text("x").with_header("X-Note", run(&[0, u64::MAX - 2, u64::MAX - 1]).concat()),
    ];
    let parts: Vec<Part> = drafts.iter().map(checked).collect();
    let boundary = boundary_from(start, &parts);
    assert_eq!(boundary.as_str(), spelled(2));
    assert!(parts.iter().all(|part| !holds(part, &boundary)));
}

/// The instructions [`boundary_from`] retires over one part holding `run`
/// numbers in a row from the start, the least of three readings.
fn instructions_past_a_run(run: u64) -> u64 {
    let start = 0x5eed_0000_0000_0000;
    let parts = [checked(&text((0..run).map(|step| spelled(start + step)).collect::<String>()))];
    let mut counter = InsnCounter::open()
        .expect("a user-space instruction counter, as tests/scaling states what it needs");
    let readings = (0..3).map(|_| {
        let (boundary, instructions) =
            counter.measure(|| boundary_from(start, &parts)).expect("the counter reads");
        assert_eq!(boundary.as_str(), spelled(start + run));
        instructions
    });
    readings.min().unwrap_or_default()
}

/// FNV-1a runs backwards, so a peer can start the steps at a run it
/// planted. Each step past it costs one lookup: a run four times as long, in
/// a part four times the size, retires at most five times the instructions.
#[test]
fn stepping_past_a_run_costs_one_lookup_a_step() {
    let (short, long) = (instructions_past_a_run(500), instructions_past_a_run(2000));
    assert!(long <= 5 * short, "{short} instructions past 500 numbers, {long} past 2000");
}

/// A reader that compares boundaries without case would find a held number
/// spelled in upper or mixed case, so it is held too.
#[test]
fn a_number_is_held_in_any_case() {
    let start = 0xabcd_ef01_2345_6789;
    for holder in ["BOUNDARY-ABCDEF0123456789", "Boundary-AbCdEf0123456789"] {
        assert_eq!(derived(start, &[text(holder)]), spelled(start + 1), "{holder}");
    }
}

/// What is no derived boundary leaves the start free: fewer than sixteen
/// digits, another prefix.
#[test]
fn only_a_whole_boundary_counts_as_held() {
    let start = 0xabcd_ef01_2345_6789;
    let held = spelled(start);
    let drafts = [
        text("x").with_header("X-Note", held.get(..held.len() - 1).unwrap()),
        text(held.replacen("boundary-", "boundary_", 1)),
    ];
    assert_eq!(derived(start, &drafts), held);
}

/// The start covers every field: parts that differ in a head line's name or
/// value, in which field a byte sits, or in which part a line sits, derive
/// different boundaries; equal parts derive the same.
#[test]
fn the_derived_boundary_changes_with_any_field() {
    let derive = |drafts: &[MultipartPart]| {
        Boundary::derive(&drafts.iter().map(checked).collect::<Vec<_>>())
    };
    let base = [text("one").with_header("X-Note", "ab"), text("two")];
    let variants = [
        vec![text("one").with_header("X-Note", "ac"), text("two")],
        vec![text("one").with_header("X-Nota", "ab"), text("two")],
        vec![text("one").with_header("X-Notea", "b"), text("two")],
        vec![text("one"), text("two").with_header("X-Note", "ab")],
        vec![text("one").with_header("X-Note", "ab").with_header("X-Note", "ab"), text("two")],
        vec![text("on").with_header("X-Note", "ab"), text("etwo")],
    ];
    assert_eq!(derive(&base), derive(&base.clone()));
    for variant in variants {
        assert_ne!(derive(&base), derive(&variant), "{variant:?}");
    }
}

/// A text of noise and of boundaries spelled for numbers at and just after
/// `start`, whole, cut short and in upper case.
fn planted_text(start: u64) -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        "[a-z0-9 -]{0,12}",
        Just("boundary-".to_string()),
        (0u64..6).prop_map(move |step| spelled(start.wrapping_add(step))),
        (0u64..6).prop_map(move |step| spelled(start.wrapping_add(step)).to_uppercase()),
        (0u64..6, 10usize..25).prop_map(move |(step, keep)| {
            spelled(start.wrapping_add(step)).chars().take(keep).collect()
        }),
    ];
    proptest::collection::vec(piece, 0..6).prop_map(|pieces| pieces.concat())
}

/// A part planting such texts in its type's parameter, a head line's name and
/// value, and its payload.
fn planted_part(start: u64) -> impl Strategy<Value = Part> {
    let line = (planted_text(start), planted_text(start))
        .prop_map(|(name, value)| (format!("X-{}", name.replace(' ', "-")), value));
    (planted_text(start), proptest::collection::vec(line, 0..3), planted_text(start)).prop_map(
        |(note, headers, payload)| {
            checked(&MultipartPart {
                content_type: format!("text/plain;note=\"{note}\""),
                headers,
                payload: payload.into_bytes(),
            })
        },
    )
}

/// A start anywhere, the wrap included, and parts holding numbers at and just
/// after it.
fn planted_parts() -> impl Strategy<Value = (u64, Vec<Part>)> {
    prop_oneof![any::<u64>(), (u64::MAX - 8)..=u64::MAX]
        .prop_flat_map(|start| (Just(start), proptest::collection::vec(planted_part(start), 1..4)))
}

proptest! {
    /// Whatever the parts hold, the boundary has RFC 2046 §5.1.1's form and
    /// no part holds it, in any case.
    #[test]
    fn a_boundary_is_well_formed_and_held_by_no_part((start, parts) in planted_parts()) {
        let boundary = boundary_from(start, &parts);
        prop_assert!(Boundary::parse(boundary.as_str()).is_ok(), "{boundary:?}");
        prop_assert!(parts.iter().all(|part| !holds(part, &boundary)), "{boundary:?} in {parts:?}");
    }
}
