//! What each window of a call took, the time between two of its keepalives:
//! the histograms `b2bua_call_window_messages` and `b2bua_call_window_events`,
//! which show the calls near a limit before one is ended for it.

use b2bua_core::rule_chain::message_cap::Window;

use super::catalogue::caps::{CALL_WINDOW_EVENTS, CALL_WINDOW_MESSAGES, WINDOW_BUCKETS};
use super::whole_histogram::WholeHistogram;
use super::B2buaMetrics;

#[derive(Debug, Default)]
pub(super) struct CallWindows {
    messages: WholeHistogram<{ WINDOW_BUCKETS.len() }>,
    events: WholeHistogram<{ WINDOW_BUCKETS.len() }>,
}

impl CallWindows {
    /// Write both histograms.
    pub(super) fn render(&self, s: &mut String) {
        self.messages.render(&CALL_WINDOW_MESSAGES, &WINDOW_BUCKETS, s);
        self.events.render(&CALL_WINDOW_EVENTS, &WINDOW_BUCKETS, s);
    }
}

impl B2buaMetrics {
    /// A call's `window` closed, at a keepalive or at the call's end.
    pub fn observe_call_window(&self, window: Window) {
        let windows = &self.inner.call_windows;
        windows.messages.observe(&WINDOW_BUCKETS, window.messages);
        windows.events.observe(&WINDOW_BUCKETS, window.events);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both histograms read from the first scrape; a window counts in each
    /// at and above what it took, one past every bound in `+Inf` alone.
    #[test]
    fn a_window_is_counted_in_both_at_and_above_what_it_took() {
        let metrics = B2buaMetrics::new();
        assert!(metrics.prometheus_text().contains("b2bua_call_window_events_count 0"));
        metrics.observe_call_window(Window { messages: 100, events: 501 });
        metrics.observe_call_window(Window { messages: 201, events: 2_001 });
        let text = metrics.prometheus_text();
        for line in [
            "b2bua_call_window_messages_bucket{le=\"90\"} 0",
            "b2bua_call_window_messages_bucket{le=\"100\"} 1",
            "b2bua_call_window_messages_bucket{le=\"200\"} 1",
            "b2bua_call_window_messages_sum 301",
            "b2bua_call_window_events_bucket{le=\"500\"} 0",
            "b2bua_call_window_events_bucket{le=\"750\"} 1",
            "b2bua_call_window_events_bucket{le=\"1000\"} 1",
            "b2bua_call_window_events_bucket{le=\"2000\"} 1",
            "b2bua_call_window_events_bucket{le=\"+Inf\"} 2",
            "b2bua_call_window_events_sum 2502",
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
    }
}
