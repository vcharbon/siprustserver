//! The shape of a generated call, a [`Cell`] by the words its draw prints,
//! moved toward the plainest call one word or more at a time.

use std::sync::OnceLock;

use callshapes::generator::{compatible_cells, Cell};

/// The plain value of each word of a cell, in the order they are tried. The
/// talk first: a short one makes the calls placed after it shorter. Then who
/// acts: a caller may do all a callee does, not the reverse.
const PLAIN: [&str; 8] = [
    "talk=short",
    "by=caller",
    "then=bye",
    "early=none",
    "win=sole",
    "1xx=plain",
    "end=caller-bye",
    "xfer=none",
];

/// Every legal shape with its words that are not plain.
fn shapes() -> &'static [(Shape, Vec<String>)] {
    static SHAPES: OnceLock<Vec<(Shape, Vec<String>)>> = OnceLock::new();
    SHAPES.get_or_init(|| {
        let cells = compatible_cells().iter();
        cells.map(|cell| (Shape(*cell), Shape(*cell).odd())).collect()
    })
}

/// Whether `word` is how long a cell's parties talk.
pub(super) fn is_talk(word: &str) -> bool {
    word.starts_with("talk=")
}

/// One legal call shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Shape(Cell);

impl Shape {
    /// The cell `draw` opens with; none where the call is no generated cell.
    pub(super) fn of(draw: &str) -> Option<Self> {
        let words = draw.split(" | ").next()?;
        compatible_cells().iter().find(|cell| cell.to_string() == words).copied().map(Self)
    }

    /// The plainest call: every word of it plain.
    pub(super) fn plainest() -> Option<Self> {
        shapes().iter().find(|(_, odd)| odd.is_empty()).map(|(shape, _)| *shape)
    }

    /// The words that are not plain, in the order they are taken away.
    pub(super) fn odd(&self) -> Vec<String> {
        let text = self.0.to_string();
        let value_of = |plain: &&str| {
            let name = plain.split('=').next();
            text.split(' ').find(|word| word.split('=').next() == name && word != plain)
        };
        PLAIN.iter().filter_map(value_of).map(str::to_string).collect()
    }

    /// The legal shape nearest to this one in which the words `out` are plain
    /// and the words `kept` stay, every word being this one's or plain; none
    /// where no call is so.
    pub(super) fn without(&self, out: &[String], kept: &[String]) -> Option<Self> {
        let odd = self.odd();
        if !odd.iter().any(|word| out.contains(word)) {
            return Some(*self);
        }
        let reached = |(_, left): &&(Shape, Vec<String>)| {
            left.iter().all(|word| odd.contains(word) && !out.contains(word))
                && kept.iter().all(|word| !odd.contains(word) || left.contains(word))
        };
        let nearest = shapes().iter().filter(reached).max_by_key(|(_, left)| left.len());
        nearest.map(|(shape, _)| *shape)
    }

    /// The filter that keeps this shape alone (`--fuzz-cells`).
    pub(super) fn filter(&self) -> String {
        self.0.to_string().replace(' ', ",")
    }
}
