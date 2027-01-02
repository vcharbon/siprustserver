//! The bencode reader: a value borrowed from its input, read under bounds
//! fixed before the first byte. An integer is `i<digits>e` in `i64`, with no
//! leading zero and no `-0`; a string is `<length>:<bytes>`, its length
//! checked against the bytes left before any slice; a list is
//! `l<values>e`; a dictionary is `d<string key><value>...e`, a repeated key
//! refused and its keys in any order (the relay does not sort them).

use std::collections::BTreeSet;
use std::fmt;

use bounds::{Depth, TooDeep};

/// The largest input read: one UDP datagram's payload.
pub const MAX_INPUT: usize = 65_535;

/// The deepest nesting of lists and dictionaries read.
pub const MAX_DEPTH: usize = 16;

/// The most values one input holds, at every depth together.
pub const MAX_ITEMS: usize = 4_096;

/// The most digits a string's length or an integer is written with.
const MAX_DIGITS: usize = 20;

/// A bencode value borrowed from its input. Its `Debug` prints the length
/// alone of a string that holds a key (RFC 4568 §6.1).
#[derive(Clone, PartialEq, Eq)]
pub enum Value<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<Value<'a>>),
    Dict(Dict<'a>),
    /// A value read for its form and not held ([`decode_passing`]): its
    /// kind.
    Passed(Passed),
}

impl fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let holds_a_key =
            |bytes: &[u8]| bytes.windows(7).any(|window| window.eq_ignore_ascii_case(b"inline:"));
        match self {
            Value::Bytes(bytes) if holds_a_key(bytes) => {
                write!(f, "Bytes({} bytes with a key)", bytes.len())
            }
            Value::Int(number) => f.debug_tuple("Int").field(number).finish(),
            Value::Bytes(bytes) => f.debug_tuple("Bytes").field(bytes).finish(),
            Value::List(list) => f.debug_tuple("List").field(list).finish(),
            Value::Dict(dict) => f.debug_tuple("Dict").field(dict).finish(),
            Value::Passed(kind) => f.debug_tuple("Passed").field(kind).finish(),
        }
    }
}

/// The kind of a value passed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    Int,
    Bytes,
    List,
    Dict,
}

impl<'a> Value<'a> {
    /// The dictionary this value is, if it is one.
    pub fn as_dict(&self) -> Option<&Dict<'a>> {
        match self {
            Value::Dict(dict) => Some(dict),
            _ => None,
        }
    }

    /// The list this value is, if it is one.
    pub fn as_list(&self) -> Option<&[Value<'a>]> {
        match self {
            Value::List(list) => Some(list),
            _ => None,
        }
    }

    /// The bytes this value is, if it is a string.
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The text this value is, if it is a string of UTF-8.
    pub fn as_text(&self) -> Option<&'a str> {
        self.as_bytes().and_then(|bytes| std::str::from_utf8(bytes).ok())
    }

    /// The integer this value is, if it is one.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }
}

/// A dictionary's entries in the order read, no key twice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dict<'a> {
    entries: Vec<(&'a [u8], Value<'a>)>,
}

impl<'a> Dict<'a> {
    /// The value of `key`, if the dictionary holds it.
    pub fn get(&self, key: &str) -> Option<&Value<'a>> {
        self.entries.iter().find(|(k, _)| *k == key.as_bytes()).map(|(_, value)| value)
    }

    /// The entries, in the order read.
    pub fn entries(&self) -> &[(&'a [u8], Value<'a>)] {
        &self.entries
    }
}

/// Why an input is not one bencode value within the bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("input of {0} bytes, over {MAX_INPUT}")]
    TooLong(usize),
    #[error("input ends inside a value")]
    Truncated,
    #[error("byte {0} starts no value")]
    Unexpected(usize),
    #[error("malformed integer at byte {0}")]
    Integer(usize),
    #[error("malformed string length at byte {0}")]
    Length(usize),
    #[error("a string at byte {0} runs past the input")]
    StringPastEnd(usize),
    #[error("a dictionary key at byte {0} is no string")]
    KeyNotString(usize),
    #[error("a dictionary key at byte {0} is repeated")]
    DuplicateKey(usize),
    #[error("more than {MAX_ITEMS} values")]
    TooManyItems,
    #[error("values {0}")]
    TooDeep(TooDeep),
    #[error("{0} bytes after the value")]
    Trailing(usize),
}

/// The one value `input` holds, nothing after it.
pub fn decode(input: &[u8]) -> Result<Value<'_>, DecodeError> {
    decode_passing(input, &[])
}

/// The one value `input` holds, as [`decode`] reads it, but for the values
/// of the keys `passed` of the outermost dictionary: each is read for its
/// form under the same depth, neither held nor counted among the values,
/// the keys of its dictionaries not checked for repeats, and stands as
/// [`Value::Passed`].
pub fn decode_passing<'a>(input: &'a [u8], passed: &[&str]) -> Result<Value<'a>, DecodeError> {
    decode_passing_within(input, passed, &[])
}

/// The one value `input` holds, as [`decode_passing`] reads it, the keys `within`
/// of every dictionary inside the outermost one passed in the same way.
pub fn decode_passing_within<'a>(
    input: &'a [u8],
    passed: &[&str],
    within: &[&str],
) -> Result<Value<'a>, DecodeError> {
    if input.len() > MAX_INPUT {
        return Err(DecodeError::TooLong(input.len()));
    }
    let mut reader = Reader { input, at: 0, items: 0, within: within.get(..0).unwrap_or_default() };
    let depth = Depth::new(MAX_DEPTH);
    let value = if reader.peek()? == b'd' {
        reader.charge()?;
        reader.dict(&depth.descend().map_err(DecodeError::TooDeep)?, passed).map(Value::Dict)?
    } else {
        reader.value(&depth)?
    };
    match input.len().checked_sub(reader.at) {
        Some(0) => Ok(value),
        Some(left) => Err(DecodeError::Trailing(left)),
        None => Err(DecodeError::Truncated),
    }
}

/// A position in the input and the values read so far.
struct Reader<'a, 'p> {
    input: &'a [u8],
    at: usize,
    items: usize,
    /// The keys passed in every dictionary inside the outermost one.
    within: &'p [&'p str],
}

impl<'a> Reader<'a, '_> {
    fn peek(&self) -> Result<u8, DecodeError> {
        self.input.get(self.at).copied().ok_or(DecodeError::Truncated)
    }

    fn advance(&mut self, by: usize) -> Result<(), DecodeError> {
        self.at = self.at.checked_add(by).ok_or(DecodeError::Truncated)?;
        Ok(())
    }

    fn charge(&mut self) -> Result<(), DecodeError> {
        if self.items >= MAX_ITEMS {
            return Err(DecodeError::TooManyItems);
        }
        self.items = self.items.saturating_add(1);
        Ok(())
    }

    fn value(&mut self, depth: &Depth) -> Result<Value<'a>, DecodeError> {
        self.charge()?;
        match self.peek()? {
            b'i' => self.integer().map(Value::Int),
            b'0'..=b'9' => self.string().map(Value::Bytes),
            b'l' => self.list(&depth.descend().map_err(DecodeError::TooDeep)?).map(Value::List),
            b'd' => {
                let depth = depth.descend().map_err(DecodeError::TooDeep)?;
                self.dict(&depth, self.within).map(Value::Dict)
            }
            _ => Err(DecodeError::Unexpected(self.at)),
        }
    }

    fn integer(&mut self) -> Result<i64, DecodeError> {
        let start = self.at;
        self.advance(1)?;
        let negative = self.peek()? == b'-';
        if negative {
            self.advance(1)?;
        }
        let digits = self.digits(DecodeError::Integer(start))?;
        if self.peek()? != b'e' {
            return Err(DecodeError::Integer(start));
        }
        self.advance(1)?;
        let leading_zero = digits.len() > 1 && digits.first() == Some(&b'0');
        if leading_zero || (negative && digits == b"0") {
            return Err(DecodeError::Integer(start));
        }
        let mut n: i64 = 0;
        for digit in digits {
            let d = i64::from(digit.wrapping_sub(b'0'));
            let next = n.checked_mul(10);
            let next =
                next.and_then(|n| if negative { n.checked_sub(d) } else { n.checked_add(d) });
            n = next.ok_or(DecodeError::Integer(start))?;
        }
        Ok(n)
    }

    /// The run of ASCII digits at the position, one to [`MAX_DIGITS`] long.
    fn digits(&mut self, malformed: DecodeError) -> Result<&'a [u8], DecodeError> {
        let rest = self.input.get(self.at..).ok_or(DecodeError::Truncated)?;
        let count =
            rest.iter().take(MAX_DIGITS.saturating_add(1)).take_while(|b| b.is_ascii_digit());
        let count = count.count();
        if count == 0 || count > MAX_DIGITS {
            return Err(malformed);
        }
        let digits = rest.get(..count).ok_or(DecodeError::Truncated)?;
        self.advance(count)?;
        Ok(digits)
    }

    fn string(&mut self) -> Result<&'a [u8], DecodeError> {
        let start = self.at;
        let digits = self.digits(DecodeError::Length(start))?;
        if digits.len() > 1 && digits.first() == Some(&b'0') {
            return Err(DecodeError::Length(start));
        }
        if self.peek()? != b':' {
            return Err(DecodeError::Length(start));
        }
        self.advance(1)?;
        let left = self.input.len().saturating_sub(self.at);
        let mut length: usize = 0;
        for digit in digits {
            let d = usize::from(digit.wrapping_sub(b'0'));
            let next = length.checked_mul(10).and_then(|n| n.checked_add(d));
            length = next.filter(|n| *n <= left).ok_or(DecodeError::StringPastEnd(start))?;
        }
        let end = self.at.checked_add(length).ok_or(DecodeError::StringPastEnd(start))?;
        let bytes = self.input.get(self.at..end).ok_or(DecodeError::StringPastEnd(start))?;
        self.at = end;
        Ok(bytes)
    }

    fn list(&mut self, depth: &Depth) -> Result<Vec<Value<'a>>, DecodeError> {
        self.advance(1)?;
        let mut values = Vec::new();
        for _ in 0..=MAX_ITEMS {
            if self.peek()? == b'e' {
                self.advance(1)?;
                return Ok(values);
            }
            values.push(self.value(depth)?);
        }
        Err(DecodeError::TooManyItems)
    }

    fn dict(&mut self, depth: &Depth, passed: &[&str]) -> Result<Dict<'a>, DecodeError> {
        self.advance(1)?;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..=MAX_ITEMS {
            let at = self.at;
            match self.peek()? {
                b'e' => {
                    self.advance(1)?;
                    return Ok(Dict { entries });
                }
                b'0'..=b'9' => {}
                _ => return Err(DecodeError::KeyNotString(at)),
            }
            self.charge()?;
            let key = self.string()?;
            if !seen.insert(key) {
                return Err(DecodeError::DuplicateKey(at));
            }
            let value = if passed.iter().any(|name| name.as_bytes() == key) {
                let kind = match self.peek()? {
                    b'i' => Passed::Int,
                    b'l' => Passed::List,
                    b'd' => Passed::Dict,
                    _ => Passed::Bytes,
                };
                self.pass(depth)?;
                Value::Passed(kind)
            } else {
                self.value(depth)?
            };
            entries.push((key, value));
        }
        Err(DecodeError::TooManyItems)
    }

    /// The value at the position read for its form only, held nowhere.
    fn pass(&mut self, depth: &Depth) -> Result<(), DecodeError> {
        let keyed = match self.peek()? {
            b'i' => return self.integer().map(drop),
            b'0'..=b'9' => return self.string().map(drop),
            b'l' => false,
            b'd' => true,
            _ => return Err(DecodeError::Unexpected(self.at)),
        };
        let inner = depth.descend().map_err(DecodeError::TooDeep)?;
        self.advance(1)?;
        for _ in 0..=self.input.len() {
            let at = self.at;
            match self.peek()? {
                b'e' => return self.advance(1),
                b'0'..=b'9' if keyed => {
                    self.string()?;
                }
                _ if keyed => return Err(DecodeError::KeyNotString(at)),
                _ => {}
            }
            self.pass(&inner)?;
        }
        Err(DecodeError::Truncated)
    }
}
