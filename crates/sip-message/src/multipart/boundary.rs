//! The boundary of a multipart body (RFC 2046 §5.1.1): its form, and the one
//! the stack derives for a body it frames itself, from the parts, so the same
//! parts always frame the same way, of one fixed length, and held by no part.

use lookup_map::LookupSet;

use super::{MultipartRefusal, Part, SingleField};

/// A boundary of RFC 2046 §5.1.1's form: 1 to 70 `bchars`, the last no
/// space. [`Boundary::parse`] and [`Boundary::derive`] are its only
/// constructors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boundary(String);

impl Boundary {
    /// `text` as a boundary, or the refusal of a text off the form.
    pub fn parse(text: &str) -> Result<Boundary, MultipartRefusal> {
        let bcharsnospace = |b: u8| b.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&b);
        let bytes = text.as_bytes();
        let formed = (1..=70).contains(&bytes.len())
            && bytes.iter().all(|&b| b == b' ' || bcharsnospace(b))
            && bytes.last().is_some_and(|&b| bcharsnospace(b));
        if formed {
            Ok(Boundary(text.to_string()))
        } else {
            Err(MultipartRefusal::BoundaryForm { boundary: text.to_string() })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `--` and the boundary: what every delimiter line starts with.
    pub(super) fn dash(&self) -> Vec<u8> {
        [b"--".as_slice(), self.0.as_bytes()].concat()
    }

    /// Whether `text` holds the boundary, case aside, as a derived one is
    /// held by no part in any case.
    pub(super) fn is_held_in(&self, text: &[u8]) -> bool {
        let boundary = self.0.to_ascii_lowercase();
        memchr::memmem::find(&text.to_ascii_lowercase(), boundary.as_bytes()).is_some()
    }

    /// A boundary no part holds, case aside, in its type, a head line or its
    /// content, and the same for the same parts: `boundary-` and the number
    /// of one `u64` as 16 lowercase hex digits, 25 of the 70 `bchars` RFC
    /// 2046 §5.1.1 allows. It holds no `:`, SP, CR or LF, so no occurrence
    /// straddles two fields the framing joins. The number starts at a hash
    /// of the parts and steps past every number a part holds after the
    /// prefix, so the work is two passes over the parts and one step per
    /// number held, whatever the parts hold.
    pub fn derive(parts: &[Part]) -> Boundary {
        boundary_from(start(parts), parts)
    }
}

/// What every derived boundary starts with. No proper prefix of it is a
/// suffix of it, case aside, so its occurrences in a text never overlap.
const PREFIX: &str = "boundary-";

/// The hex digits after [`PREFIX`]: one `u64`.
const DIGITS: usize = 16;

/// [`Boundary::derive`], the number the steps start at stated.
fn boundary_from(start: u64, parts: &[Part]) -> Boundary {
    let number = first_free(start, &held_numbers(parts));
    Boundary(format!("{PREFIX}{number:016x}"))
}

/// What `part` is framed from, as the derivation reads it: its type as
/// written, each further head line's name and value, its content.
fn fields(part: &Part) -> impl Iterator<Item = &[u8]> {
    let further = part.head().fields_but(&[SingleField::ContentType]);
    let head = further.flat_map(|field| [field.name().as_bytes(), field.value().as_bytes()]);
    let content: &[u8] = part.content();
    std::iter::once(part.content_type().as_bytes()).chain(head).chain([content])
}

/// The first of `start`, `start + 1`, … (wrapping) that `held` lacks.
/// `held.len()` steps reach it: that many held numbers in a row are all of
/// them, so the next one is free.
fn first_free(start: u64, held: &LookupSet<u64>) -> u64 {
    let mut number = start;
    for _ in 0..held.len() {
        if !held.contains(&number) {
            break;
        }
        number = number.wrapping_add(1);
    }
    number
}

/// Every number a field of `parts` holds as a derived boundary spells it,
/// case aside: [`DIGITS`] hex digits right after [`PREFIX`].
fn held_numbers(parts: &[Part]) -> LookupSet<u64> {
    parts
        .iter()
        .flat_map(fields)
        .flat_map(|field| after_prefix(field).filter_map(move |at| number_at(field, at)))
        .collect()
}

/// Each offset of `field` right after an occurrence of [`PREFIX`], case
/// aside. Each `b` or `B` costs one comparison of the prefix's length.
fn after_prefix(field: &[u8]) -> impl Iterator<Item = usize> + '_ {
    memchr::memchr2_iter(b'b', b'B', field).filter_map(move |at| {
        let end = at.checked_add(PREFIX.len())?;
        field.get(at..end)?.eq_ignore_ascii_case(PREFIX.as_bytes()).then_some(end)
    })
}

/// The number [`DIGITS`] hex digits, of either case, spell at `at` of
/// `field`.
fn number_at(field: &[u8], at: usize) -> Option<u64> {
    let digits = field.get(at..at.checked_add(DIGITS)?)?;
    digits.iter().try_fold(0u64, |number, &digit| {
        Some(number.checked_mul(16)? | u64::from(char::from(digit).to_digit(16)?))
    })
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// A hash (FNV-1a, 64 bits) of everything `parts` are framed from: each
/// part's count of further head lines, then its type, each further head
/// line's name and value and its content, each after its length. A byte
/// added to a field, or moved from one to the next, is another input.
fn start(parts: &[Part]) -> u64 {
    parts.iter().fold(FNV_OFFSET, |hash, part| {
        let further = part.head().fields_but(&[SingleField::ContentType]).count();
        let hash = hashed_count(hash, further);
        fields(part).fold(hash, |hash, field| hashed(hashed_count(hash, field.len()), field))
    })
}

/// `hash` after `count` as eight bytes, whatever the target's pointer width.
fn hashed_count(hash: u64, count: usize) -> u64 {
    hashed(hash, &u64::try_from(count).unwrap_or(u64::MAX).to_le_bytes())
}

/// `hash` after `bytes`.
fn hashed(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, &byte| (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
