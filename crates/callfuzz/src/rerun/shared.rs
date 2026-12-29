//! What a call holds of the words the calls of its failure share, as its run
//! tells them ([`crate::out::Word`]).

use std::cmp::Reverse;

use crate::only::covers;
use crate::out::Word;

/// How telling the word that names a piece is, the most telling 0.
type Told<'a> = &'a dyn Fn(&str) -> Option<usize>;

/// `held`, what a call may do without, as what its failure's calls do not
/// share, then what they share, the least telling first in each. Shared are
/// the pieces a word of `told` names that three failing calls in four drew,
/// else, a failure having two causes at times, one in two; else those such a
/// word names the dimension of.
pub(super) fn split(held: Vec<String>, told: &[Word]) -> (Vec<String>, Vec<String>) {
    let drawn_by = |percent: usize| -> Vec<&str> {
        let often = told.iter().filter(|word| 100 * word.failing >= percent * word.of_failing);
        often.map(|word| word.word.as_str()).collect()
    };
    let (most, half) = (drawn_by(75), drawn_by(50));
    let exact = |words: &[&str], piece: &str| words.iter().position(|word| covers(piece, word));
    let named = |piece: &str| half.iter().position(|word| covers(word, piece));
    let ways: [Told<'_>; 3] = [&|piece| exact(&most, piece), &|piece| exact(&half, piece), &named];
    let way = ways.into_iter().find(|way| held.iter().any(|piece| way(piece).is_some()));
    let shared = |piece: &str| way.and_then(|way| way(piece));
    let (mut expected, mut rest): (Vec<_>, Vec<_>) =
        held.into_iter().partition(|piece| shared(piece).is_some());
    expected.sort_by_key(|piece| Reverse(shared(piece)));
    rest.sort_by_key(|piece| named(piece).is_some());
    (rest, expected)
}
