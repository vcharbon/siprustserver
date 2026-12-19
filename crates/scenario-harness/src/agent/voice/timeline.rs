//! The spans of a call's time a voice notes, in milliseconds of the run's
//! recording: when the test let it speak and the descriptions in force did
//! not let it send, and when the test held the call for it.

/// One span: from `from_ms` to `until_ms`, `None` while it lasts, and what
/// held over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Span<T> {
    pub(super) from_ms: u64,
    pub(super) until_ms: Option<u64>,
    pub(super) what: T,
}

impl<T> Span<T> {
    /// Its end, `now_ms` while it lasts.
    fn end(&self, now_ms: u64) -> u64 {
        self.until_ms.unwrap_or(now_ms).max(self.from_ms)
    }
}

/// The spans over which something held, in order and apart.
#[derive(Debug, Clone)]
pub(super) struct Timeline<T> {
    spans: Vec<Span<T>>,
}

impl<T> Default for Timeline<T> {
    fn default() -> Self {
        Self { spans: Vec::new() }
    }
}

impl<T: Copy + PartialEq> Timeline<T> {
    /// From `at_ms`, `now` holds, nothing when `None`: the span that lasts
    /// ends when what it holds differs, and one opens for `now`.
    pub(super) fn set(&mut self, at_ms: u64, now: Option<T>) {
        let open = self.spans.last_mut().filter(|s| s.until_ms.is_none());
        match open {
            Some(span) if Some(span.what) == now => return,
            Some(span) => span.until_ms = Some(at_ms),
            None => {}
        }
        if let Some(what) = now {
            self.spans.push(Span { from_ms: at_ms, until_ms: None, what });
        }
    }

    pub(super) fn spans(&self) -> &[Span<T>] {
        &self.spans
    }
}

/// How long `spans` held up to `cut_ms` where no span of `minus` held, a
/// span that lasts ending at `now_ms`.
pub(super) fn uncovered<T, U>(
    spans: &[Span<T>],
    minus: &[Span<U>],
    cut_ms: u64,
    now_ms: u64,
) -> u64 {
    uncovered_spans(spans, minus, cut_ms, now_ms)
        .iter()
        .map(|(from, until)| until.saturating_sub(*from))
        .sum()
}

/// The spans, from and until in milliseconds, over which `spans` held up
/// to `cut_ms` and no span of `minus` held, a span that lasts ending at
/// `now_ms`, in order.
pub(super) fn uncovered_spans<T, U>(
    spans: &[Span<T>],
    minus: &[Span<U>],
    cut_ms: u64,
    now_ms: u64,
) -> Vec<(u64, u64)> {
    let mut uncovered = Vec::new();
    for span in spans {
        let (mut from, until) = (span.from_ms, span.end(now_ms).min(cut_ms));
        for m in minus {
            let (covered_from, covered_until) = (m.from_ms.max(from), m.end(now_ms).min(until));
            if covered_from >= covered_until {
                continue;
            }
            if covered_from > from {
                uncovered.push((from, covered_from));
            }
            from = from.max(covered_until);
        }
        if until > from {
            uncovered.push((from, until));
        }
    }
    uncovered
}

/// The length in milliseconds of the longest span `spans` make, from and
/// until each, once those apart by less than `gap_ms` are joined: nothing
/// fits between them that would break them.
pub(super) fn longest_joined(mut spans: Vec<(u64, u64)>, gap_ms: u64) -> u64 {
    spans.sort_unstable();
    let mut joined: Option<(u64, u64)> = None;
    let mut longest = 0u64;
    for (from, until) in spans {
        joined = match joined {
            Some((start, end)) if from < end.saturating_add(gap_ms) => {
                Some((start, end.max(until)))
            }
            _ => Some((from, until)),
        };
        if let Some((start, end)) = joined {
            longest = longest.max(end.saturating_sub(start));
        }
    }
    longest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_span_counts_where_no_span_minus_holds_up_to_the_cut() {
        let mut closed = Timeline::default();
        closed.set(1_000, Some('c'));
        closed.set(4_000, None);
        closed.set(6_000, Some('c'));
        let mut held = Timeline::default();
        held.set(2_000, Some(()));
        held.set(3_000, None);
        let spans = closed.spans();
        assert_eq!(uncovered(spans, held.spans(), 10_000, 8_000), 4_000);
        assert_eq!(uncovered(spans, held.spans(), 7_000, 8_000), 3_000);
        assert_eq!(uncovered::<char, ()>(spans, &[], 10_000, 8_000), 5_000);
        let apart = uncovered_spans(spans, held.spans(), 10_000, 8_000);
        assert_eq!(apart, [(1_000, 2_000), (3_000, 4_000), (6_000, 8_000)]);
    }

    #[test]
    fn spans_apart_by_less_than_the_gap_join_and_one_apart_by_it_does_not() {
        let spans = vec![(100, 120), (0, 20), (20, 40), (59, 80), (120, 400)];
        assert_eq!(longest_joined(spans, 20), 300, "40 to 59 joins, 80 to 100 does not");
        assert_eq!(longest_joined(vec![(0, 20), (40, 60)], 20), 20);
        assert_eq!(longest_joined(Vec::new(), 20), 0);
    }

    #[test]
    fn setting_what_already_holds_keeps_its_span() {
        let mut closed = Timeline::default();
        closed.set(1_000, Some('c'));
        closed.set(2_000, Some('c'));
        closed.set(3_000, Some('d'));
        closed.set(4_000, None);
        let spans: Vec<(u64, Option<u64>, char)> =
            closed.spans().iter().map(|s| (s.from_ms, s.until_ms, s.what)).collect();
        assert_eq!(spans, [(1_000, Some(3_000), 'c'), (3_000, Some(4_000), 'd')]);
    }
}
