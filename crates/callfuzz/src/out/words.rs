//! The words of a run's draws more frequent among the calls that failed one
//! way than among those that passed.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The least calls of each side a word is told from: fewer say nothing.
pub const FAILING_AT_LEAST: usize = 3;
pub const PASSING_AT_LEAST: usize = 20;

/// The most words told of one failure mode.
const TOLD: usize = 5;

/// The least weight of evidence ([`weight`]) a word is told at: about one word
/// in a thousand reaches it by chance.
const WEIGHT_AT_LEAST: f64 = 5.4;

/// One word, the calls drawn with it on each side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Word {
    pub word: String,
    pub failing: usize,
    pub of_failing: usize,
    pub passing: usize,
    pub of_passing: usize,
}

/// The words of the `failing` calls' draws that are over-represented against
/// the `passing` calls', the most telling first; of words the same calls drew,
/// the shortest. None under [`FAILING_AT_LEAST`] or [`PASSING_AT_LEAST`].
pub fn telling(failing: &[&str], passing: &[&str]) -> Vec<Word> {
    if failing.len() < FAILING_AT_LEAST || passing.len() < PASSING_AT_LEAST {
        return Vec::new();
    }
    let failing_words: Vec<BTreeSet<String>> = failing.iter().map(|d| words(d)).collect();
    let mut holders: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (call, words) in failing_words.iter().enumerate() {
        words.iter().for_each(|w| holders.entry(w).or_default().push(call));
    }
    let mut passed: BTreeMap<&str, usize> = BTreeMap::new();
    for word in passing.iter().flat_map(|d| words(d)) {
        if let Some((word, _)) = holders.get_key_value(word.as_str()) {
            *passed.entry(*word).or_default() += 1;
        }
    }
    let mut told: Vec<(f64, &str, &Vec<usize>, usize)> = holders
        .iter()
        .map(|(word, calls)| {
            let held = passed.get(word).copied().unwrap_or(0);
            let weight = weight(calls.len(), failing.len(), held, passing.len());
            (weight, *word, calls, held)
        })
        .filter(|(weight, ..)| *weight >= WEIGHT_AT_LEAST)
        .collect();
    told.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.len().cmp(&b.1.len())).then(a.1.cmp(b.1)));
    let mut seen = BTreeSet::new();
    told.retain(|(_, _, calls, held)| seen.insert((*calls, *held)));
    told.into_iter()
        .take(TOLD)
        .map(|(_, word, calls, passing_with)| Word {
            word: word.to_string(),
            failing: calls.len(),
            of_failing: failing.len(),
            passing: passing_with,
            of_passing: passing.len(),
        })
        .collect()
}

/// How little one share explains both sides: the log-likelihood ratio of the
/// `failing` calls of `of_failing` and the `passing` ones of `of_passing`
/// holding a word, 0 for a word no more frequent among the failing.
fn weight(failing: usize, of_failing: usize, passing: usize, of_passing: usize) -> f64 {
    let share = |calls: usize, of: usize| calls as f64 / of as f64;
    let pooled = share(failing + passing, of_failing + of_passing);
    if share(failing, of_failing) <= pooled {
        return 0.0;
    }
    let part = |calls: usize, of: usize, pooled: f64| match calls {
        0 => 0.0,
        calls => calls as f64 * (share(calls, of) / pooled).ln(),
    };
    part(failing, of_failing, pooled)
        + part(of_failing - failing, of_failing, 1.0 - pooled)
        + part(passing, of_passing, pooled)
        + part(of_passing - passing, of_passing, 1.0 - pooled)
}

/// The words of `draw`: each of its space-separated tokens without what is the
/// call's own (an instant, a duration, a count), then for a dimension of
/// `<name>:<value>[,<value>…]` its name and each `<name>:<value>`.
pub fn words(draw: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for token in tokens(draw) {
        let token = without_counted_groups(&token);
        let token = cut(&token);
        let (name, values) = token.split_once(':').unwrap_or((token, ""));
        if PARTIES.contains(&name) {
            out.insert(token.to_string());
            continue;
        }
        let name = name.trim_end_matches('*');
        let values = values.split([',', '|', '+']).filter(|v| !v.is_empty() && !counted(v));
        out.extend(values.map(|v| format!("{name}:{v}")));
        out.insert(name.to_string());
    }
    out.retain(|word| !matches!(word.as_str(), "" | "|"));
    out
}

/// The parties an audio change is drawn on, `<party>:<change>`.
const PARTIES: [&str; 2] = ["alice", "bob"];

/// The tokens of `draw`, split at the spaces outside parentheses.
fn tokens(draw: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut depth = 0_usize;
    for c in draw.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        match c {
            ' ' if depth == 0 => out.push(String::new()),
            c => out.last_mut().into_iter().for_each(|t| t.push(c)),
        }
    }
    out
}

fn counted(text: &str) -> bool {
    text.contains(|c: char| c.is_ascii_digit())
}

/// `token` without its parenthesised groups that count something.
fn without_counted_groups(token: &str) -> String {
    let mut out = String::new();
    let mut rest = token;
    while let Some((before, group)) = rest.split_once('(') {
        let (inside, after) = group.split_once(')').unwrap_or((group, ""));
        out.push_str(before);
        if !counted(inside) {
            out.push_str(&format!("({inside})"));
        }
        rest = after;
    }
    out + rest
}

/// `token` up to the instant, the bound or the count its draw gave it
/// (`@2967ms`, `+1447ms`, `<600ms`).
fn cut(token: &str) -> &str {
    let digit = |at: usize| token[at + 1..].starts_with(|c: char| c.is_ascii_digit());
    let end = token.char_indices().find(|&(at, c)| matches!(c, '@' | '+' | '<') && digit(at));
    end.map_or(token, |(at, _)| &token[..at])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word is its dimension and its value, never the instant or the length
    /// drawn for the call.
    #[test]
    fn a_word_holds_nothing_of_the_call_s_own() {
        let draw = "by=caller end=caller-bye | audio alice:leap(ts wraps)@4864ms \
                    bob:loss(9%,3 in a row)@0ms | Wrap cancel+1447ms jitter<600ms hdr:injection \
                    decor(bob):X-Long|fold+split ack-hold(alice)*:1314ms answers(bob):update=hold744";
        let words = words(draw);
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        assert_eq!(
            words,
            [
                "Wrap",
                "ack-hold(alice)",
                "alice:leap(ts wraps)",
                "answers(bob)",
                "audio",
                "bob:loss",
                "by=caller",
                "cancel",
                "decor(bob)",
                "decor(bob):X-Long",
                "decor(bob):fold",
                "decor(bob):split",
                "end=caller-bye",
                "hdr",
                "hdr:injection",
                "jitter",
            ]
        );
    }

    /// The word the failing calls share and few passing ones hold is told with
    /// its counts; one as frequent on both sides is not.
    #[test]
    fn the_word_the_failing_calls_share_is_told() {
        let failing = ["by=caller cancel+5ms"; 4];
        let mut passing = vec!["by=caller"; 38];
        passing.extend(["by=caller cancel+9ms"; 2]);
        let told = telling(&failing, &passing);
        let cancel =
            Word { word: "cancel".into(), failing: 4, of_failing: 4, passing: 2, of_passing: 40 };
        assert_eq!(told, [cancel]);
        assert_eq!(telling(&failing[..2], &passing), [], "too few failed");
        assert_eq!(telling(&failing, &passing[..19]), [], "too few passed");
    }
}
