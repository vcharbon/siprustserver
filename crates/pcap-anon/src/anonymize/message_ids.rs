//! The message-id pass: the left side of every message or content id
//! ([`crate::rewrite::message_ids`]) maps whole, as its percent-decoded
//! form, to one fake wherever an id stands, so a reference and the
//! `Content-ID` it names stay equal, and nowhere else. An id that is a
//! number (`+` and digits) takes the number's fake, as the number pass
//! writes it elsewhere; any other takes a fake of its shape, every letter and
//! digit drawn — none kept for being short — keyed by the seed and drawn again
//! until it is no raw id and no other id's fake, so no two ids merge. A URI
//! writes its fake as it wrote the raw id: an escape stays an escape of the
//! fake's byte, so the datagram keeps its width.

use std::collections::{HashMap, HashSet};

use super::identifiers::shaped;
use crate::fake::Seed;
use crate::rewrite::message_ids::{escape_at, sites, Site};

/// The draws of a fake before the pass gives up on a fresh one and keeps the
/// last (an id with no letter or digit has one fake: itself).
const DRAWS: u32 = 128;

/// Message-id left sides → their fakes.
pub(super) struct MessageIdPass {
    fakes: HashMap<Vec<u8>, Vec<u8>>,
}

impl MessageIdPass {
    /// The one-to-one mapping of `lefts` (decoded) under `seed`, drawn in byte
    /// order, a number's fake being `number` of it.
    pub(super) fn new(
        lefts: &HashSet<Vec<u8>>,
        number: impl Fn(&[u8]) -> Vec<u8>,
        seed: &Seed,
    ) -> MessageIdPass {
        let mut lefts: Vec<&Vec<u8>> = lefts.iter().collect();
        lefts.sort();
        let mut taken: HashSet<Vec<u8>> = lefts.iter().map(|l| (*l).clone()).collect();
        let mut fakes = HashMap::new();
        for left in lefts {
            let digits = left.strip_prefix(b"+").unwrap_or(left);
            let numeric = !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
            let as_number = numeric.then(|| number(left)).filter(|f| f != left);
            let fake = as_number.unwrap_or_else(|| {
                let draws = (0..DRAWS).map(|draw| shaped(seed, b"message-id", left, draw));
                let mut last = left.clone();
                for fake in draws {
                    if !taken.contains(&fake) {
                        last = fake;
                        break;
                    }
                    last = fake;
                }
                last
            });
            taken.insert(fake.clone());
            fakes.insert(left.clone(), fake);
        }
        MessageIdPass { fakes }
    }

    /// Every fake the pass draws.
    pub(super) fn fakes(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.fakes.values()
    }

    /// `bytes` with the left side of every id replaced by its fake; an id the
    /// discovery never met stays as it is.
    pub(super) fn apply(&self, bytes: &mut [u8]) {
        for site in sites(bytes) {
            let Some(fake) = self.fakes.get(&site.decoded_left(bytes)) else { continue };
            write(bytes, &site, fake);
        }
    }
}

/// `fake` written over the left side of `site` in `bytes`, an escape of a URI
/// written as an escape of the fake's byte.
fn write(bytes: &mut [u8], site: &Site, fake: &[u8]) {
    let mut at = site.left.start;
    for &byte in fake {
        if at >= site.left.end {
            return;
        }
        if site.escaped && escape_at(bytes, at).is_some() {
            bytes[at + 1..at + 3].copy_from_slice(format!("{byte:02X}").as_bytes());
            at += 3;
        } else {
            bytes[at] = byte;
            at += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(lefts: &[&str]) -> MessageIdPass {
        let lefts = lefts.iter().map(|l| l.as_bytes().to_vec()).collect();
        let number =
            |n: &[u8]| n.iter().map(|b| if b.is_ascii_digit() { b'7' } else { *b }).collect();
        MessageIdPass::new(&lefts, number, &Seed::from_bytes([7; 32]))
    }

    fn applied(pass: &MessageIdPass, text: &str) -> String {
        let mut bytes = text.as_bytes().to_vec();
        pass.apply(&mut bytes);
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_reference_and_its_content_id_map_alike_short_words_included() {
        let p = pass(&["amy.lee", "locAone", "+2861113333"]);
        let out = applied(
            &p,
            "Content-ID: <amy.lee@h.zz>\r\nCall-Info: <cid:amy.lee@h.zz>\r\n\
             Content-ID: <locAone@h.zz>\r\nGeolocation: <cid:loc%41one@h.zz>\r\n\
             Geolocation: <cid:+2861113333@h.zz>\r\nX-Other: amy.lee\r\n",
        );
        let lines: Vec<&str> = out.lines().collect();
        let left = |line: &str, open: &str| {
            line[line.find(open).unwrap() + open.len()..].split('@').next().unwrap().to_string()
        };
        let amy = left(lines[0], "<");
        assert_ne!(amy, "amy.lee");
        assert_eq!(amy.len(), 7);
        assert_eq!(left(lines[1], "cid:"), amy);
        let loc = left(lines[2], "<");
        let escaped = left(lines[3], "cid:");
        assert_eq!(
            String::from_utf8(crate::rewrite::message_ids::percent_decoded(escaped.as_bytes()))
                .unwrap(),
            loc
        );
        assert_eq!(escaped.len(), "loc%41one".len());
        assert_eq!(left(lines[4], "cid:"), "+7777777777", "a number takes the number's fake");
        assert_eq!(lines[5], "X-Other: amy.lee", "a word outside an id stays");
    }

    #[test]
    fn two_ids_never_merge() {
        let p = pass(&["a1", "b2", "c3", "d4"]);
        let fakes: HashSet<&Vec<u8>> = p.fakes().collect();
        assert_eq!(fakes.len(), 4);
    }
}
