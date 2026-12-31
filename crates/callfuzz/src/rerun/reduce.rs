//! What a failing call needs, found by taking away its network's faults, what it
//! drew and what its shape has beyond the plainest call, in halves, while the
//! failure still shows about as often.

use super::shape::{is_talk, Shape};
use super::{shared, Refused, Say};
use crate::only::{pieces, NONE};
use crate::out::Word;

/// What is left of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Left {
    /// The network faults of its run ([`super::command::Recorded::faults`]).
    pub faults: Vec<String>,
    /// The pieces of its draw ([`pieces`]).
    pub drawn: Vec<String>,
    /// Its shape, where it is a generated cell.
    pub shape: Option<Shape>,
}

impl Left {
    pub(super) fn of(draw: &str, faults: &[String]) -> Self {
        Self { faults: faults.to_vec(), drawn: pieces(draw), shape: Shape::of(draw) }
    }

    /// The plainest call, on a network without faults.
    pub(super) fn nothing() -> Self {
        Self { faults: Vec::new(), drawn: Vec::new(), shape: Shape::plainest() }
    }

    /// The words of its shape that are not plain.
    fn odd(&self) -> Vec<String> {
        self.shape.iter().flat_map(Shape::odd).collect()
    }

    /// The cause, a word each: the network's faults, the pieces drawn, then the
    /// shape's.
    pub(super) fn needs(&self) -> Vec<String> {
        [self.faults.clone(), self.drawn.clone(), self.odd()].concat()
    }

    /// Everything that may be taken away: the talk, the network's faults, the
    /// pieces drawn, then the rest of the shape.
    fn held(&self) -> Vec<String> {
        let (talk, rest): (Vec<_>, Vec<_>) = self.odd().into_iter().partition(|w| is_talk(w));
        [talk, self.faults.clone(), self.drawn.clone(), rest].concat()
    }

    /// This call without `out`, `kept` staying; none where no legal call is so.
    fn without(&self, out: &[String], kept: &[String]) -> Option<Self> {
        let kept_of = |held: &[String]| -> Vec<String> {
            held.iter().filter(|word| !out.contains(word)).cloned().collect()
        };
        let shape = match &self.shape {
            Some(shape) => Some(shape.without(out, kept)?),
            None => None,
        };
        Some(Self { faults: kept_of(&self.faults), drawn: kept_of(&self.drawn), shape })
    }

    /// What this call holds and `next` does not.
    fn beyond(&self, next: &Self) -> Vec<String> {
        let held = next.held();
        self.held().into_iter().filter(|word| !held.contains(word)).collect()
    }

    /// The words that keep the pieces drawn and nothing else
    /// ([`crate::Only::parse`]).
    pub(super) fn only(&self) -> Vec<String> {
        match self.drawn.is_empty() {
            true => vec![NONE.to_string()],
            false => self.drawn.clone(),
        }
    }
}

/// What one step showed.
#[derive(Debug, Clone, Default)]
pub(super) struct Shown {
    /// The calls that failed so, and those placed.
    pub failing: usize,
    pub calls: u64,
    /// The calls, none of `failing`, that failed so behind a failure the call
    /// did not show as drawn.
    pub behind: usize,
    pub draw: String,
}

impl Shown {
    /// `k of n`, and what is not counted.
    pub(super) fn told(&self) -> String {
        let counted = format!("{} of {}", self.failing, self.calls);
        match self.behind {
            0 => counted,
            behind => format!("{counted} ({behind} more behind another failure)"),
        }
    }

    /// Whether the failure shows here about as often as in `first`: half as
    /// often at least.
    pub(super) fn holds(&self, first: &Shown) -> bool {
        self.failing > 0 && self.failing * 2 >= first.failing
    }
}

/// Places the call as what is left of it, or as drawn, the `n`th step.
pub(super) type Step<'a> = dyn FnMut(usize, Option<&Left>) -> Result<Shown, Refused> + 'a;

/// A failure reduced.
pub(super) struct Reduced {
    pub left: Left,
    /// What the call showed as drawn.
    pub first: Shown,
    /// The steps placed.
    pub steps: usize,
}

/// What is left of a call of a run that states `faults` once all it fails
/// without is gone, each step told as it is known; none where the failure does
/// not show at the start. What the words `told` of the failure do not name goes
/// first, all of it at once. A word kept is tried again once less is left
/// beside it: what stood beside it may have hidden the failure.
pub(super) fn reduce(
    step: &mut Step<'_>,
    faults: &[String],
    told: &[Word],
    say: &mut Say<'_>,
) -> Result<Option<Reduced>, Refused> {
    let first = step(1, None)?;
    let left = Left::of(&first.draw, faults);
    say(format!("  1. {} as drawn: {}", first.told(), left.held().join(" ")));
    if first.failing == 0 {
        return Ok(None);
    }
    if (first.failing as u64) < first.calls {
        say("     it fails so only sometimes: a piece may be kept or lost by chance, state a \
             higher --times"
            .into());
    }
    let (rest, expected) = shared::split(left.held(), told);
    let mut halving = Halving { step, say, first, left, kept: Vec::new(), steps: 1 };
    halving.take_away(&rest, None)?;
    let (least, most) = expected.split_at(expected.len() / 2);
    halving.take_away(least, None)?;
    halving.take_away(most, None)?;
    halving.settle()?;
    let Halving { first, left, steps, .. } = halving;
    Ok(Some(Reduced { left, first, steps }))
}

struct Halving<'a, 'b> {
    step: &'a mut Step<'b>,
    say: &'a mut Say<'b>,
    first: Shown,
    left: Left,
    /// The words the failure was not seen without, each with what was left of
    /// the call when it was tried.
    kept: Vec<(String, Left)>,
    steps: usize,
}

impl Halving<'_, '_> {
    /// Take away `words`, all at once where the failure still shows, else half
    /// by half; whether all of them went. What the shape reached does not draw
    /// goes with them. `tried` is a call placed without them and what it showed.
    fn take_away(
        &mut self,
        words: &[String],
        tried: Option<(Left, Shown)>,
    ) -> Result<bool, Refused> {
        let held = self.left.held();
        let words: Vec<String> = words.iter().filter(|w| held.contains(w)).cloned().collect();
        if words.is_empty() {
            return Ok(true);
        }
        let tried = match (tried, self.left.without(&words, &self.kept_words())) {
            (Some(tried), _) => Some(tried),
            (None, None) => None,
            (None, Some(mut next)) => {
                let shown = self.place(&next)?;
                if shown.holds(&self.first) {
                    let drawn = pieces(&shown.draw);
                    next.drawn.retain(|piece| drawn.contains(piece));
                    self.went(next, &shown);
                    return Ok(true);
                }
                if words.len() > 1 {
                    let (n, told) = (self.steps, shown.told());
                    let gone = self.left.beyond(&next).join(" ");
                    (self.say)(format!("  {n}. {told} without {gone}: some of it is needed"));
                }
                Some((next, shown))
            }
        };
        if let [word] = &words[..] {
            self.keep(word, tried.as_ref());
            return Ok(false);
        }
        let half = if is_talk(&words[0]) { 1 } else { words.len() / 2 };
        let went = self.take_away(&words[..half], None)?;
        self.take_away(&words[half..], tried.filter(|_| went))?;
        Ok(false)
    }

    /// Try again each word kept while more was left of the call than now.
    fn settle(&mut self) -> Result<(), Refused> {
        while let Some(n) = self.kept.iter().position(|(_, left)| *left != self.left) {
            let (word, _) = self.kept.remove(n);
            let alone = std::slice::from_ref(&word);
            match self.left.without(alone, &self.kept_words()) {
                Some(_) => {
                    self.take_away(alone, None)?;
                }
                None => self.kept.push((word, self.left.clone())),
            }
        }
        Ok(())
    }

    fn kept_words(&self) -> Vec<String> {
        self.kept.iter().map(|(word, _)| word.clone()).collect()
    }

    fn place(&mut self, next: &Left) -> Result<Shown, Refused> {
        self.steps += 1;
        (self.step)(self.steps, Some(next))
    }

    fn went(&mut self, next: Left, shown: &Shown) {
        let held = next.held();
        let gone = self.left.beyond(&next);
        let what = match held.len() < gone.len() {
            true if held.is_empty() => "with none of it".to_string(),
            true => format!("with only {}", held.join(" ")),
            false => format!("without {}", gone.join(" ")),
        };
        let line = format!("  {}. {} {what}", self.steps, shown.told());
        (self.say)(line);
        self.left = next;
    }

    fn keep(&mut self, word: &str, tried: Option<&(Left, Shown)>) {
        let why = match tried {
            Some((next, shown)) => {
                let others = self.left.beyond(next).into_iter().filter(|gone| gone != word);
                let without = std::iter::once("it".to_string()).chain(others);
                let without = without.collect::<Vec<_>>().join(" and ");
                format!("{} without {without}, {} with", shown.told(), self.first.told())
            }
            None => format!("no call is legal without it and with {}", self.kept_words().join(" ")),
        };
        (self.say)(format!("  {}. {word} kept: {why}", self.steps));
        self.kept.push((word.to_string(), self.left.clone()));
    }
}

#[cfg(test)]
mod tests;
