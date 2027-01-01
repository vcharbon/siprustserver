//! A key in the head of a message: key parameters of RFC 4568 §9.1 written in
//! a header's text, a `Warning` that repeats an `a=crypto` line for one. No
//! header has a place for them, so nothing opens them again:
//! [`without_head_keys`] blots them out of a message received, and
//! [`head_states_key`] tells a head that held them.

use crate::rebodied::body_of;

/// What precedes a key among its parameters.
const INLINE: &[u8] = b"inline";

/// The base64 octets of the shortest master key and salt of a suite, 28
/// octets, unpadded.
const SHORTEST: usize = 38;

/// What stands for each octet of a key blotted out.
const BLOT: u8 = b'*';

/// `image`, a message's bytes, with every key its head states blotted out,
/// octet for octet; `None` where it states none.
pub fn without_head_keys(image: &[u8]) -> Option<Vec<u8>> {
    let head = head_of(image);
    let mut keys = keys_in(head, is_base64).peekable();
    keys.peek()?;
    let mut out = image.to_vec();
    for key in keys {
        out.get_mut(key).into_iter().flatten().for_each(|octet| *octet = BLOT);
    }
    Some(out)
}

/// Whether the head of `image`, a message's bytes, states a key, blotted out
/// or not.
pub fn head_states_key(image: &[u8]) -> bool {
    keys_in(head_of(image), |octet| is_base64(octet) || octet == BLOT).next().is_some()
}

/// `image` up to its body, all of it where no blank line ends its head.
fn head_of(image: &[u8]) -> &[u8] {
    let body = body_of(image).map_or(0, <[u8]>::len);
    image.get(..image.len().saturating_sub(body)).unwrap_or(image)
}

/// Where each key of `head` stands, `of_key` telling its octets.
fn keys_in(
    head: &[u8],
    of_key: fn(u8) -> bool,
) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let colons = head.iter().enumerate().filter(|(_, octet)| **octet == b':');
    colons.filter_map(move |(colon, _)| {
        let before = head.get(..colon)?;
        let named = before.get(before.len().checked_sub(INLINE.len())?..)?;
        let from = colon.saturating_add(1);
        let length = head.get(from..)?.iter().take_while(|octet| of_key(**octet)).count();
        let states = named.eq_ignore_ascii_case(INLINE) && length >= SHORTEST;
        states.then(|| from..from.saturating_add(length))
    })
}

fn is_base64(octet: u8) -> bool {
    octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'/' | b'=')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 40 octets of base64: what stands in for a key of 30.
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn head(warning: &str) -> String {
        format!("SIP/2.0 488 Not Acceptable Here\r\nWarning: 399 a.example \"{warning}\"\r\n\r\n")
    }

    #[test]
    fn a_key_in_a_header_is_blotted_out_and_still_told() {
        for name in ["inline:", "INLINE:"] {
            let received = head(&format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 {name}{KEY}|2^20"));
            let blotted = without_head_keys(received.as_bytes()).unwrap();
            assert_eq!(
                String::from_utf8(blotted.clone()).unwrap(),
                received.replace(KEY, &"*".repeat(40))
            );
            assert!(head_states_key(received.as_bytes()) && head_states_key(&blotted));
            assert_eq!(without_head_keys(&blotted), None);
        }
    }

    #[test]
    fn a_head_that_states_none_is_left_as_it_is() {
        let in_body = format!("{}a=crypto:1 AEAD_AES_128_GCM inline:{KEY}\r\n", head("none"));
        for image in [head("inline: see body"), head("inline:tooshort"), in_body, String::new()] {
            assert_eq!(without_head_keys(image.as_bytes()), None, "{image}");
            assert!(!head_states_key(image.as_bytes()), "{image}");
        }
    }
}
