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
    spans
        .iter()
        .map(|span| {
            let (from, until) = (span.from_ms, span.end(now_ms).min(cut_ms));
            let covered: u64 = minus
                .iter()
                .map(|m| m.end(now_ms).min(until).saturating_sub(m.from_ms.max(from)))
                .sum();
            until.saturating_sub(from).saturating_sub(covered)
        })
        .sum()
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
