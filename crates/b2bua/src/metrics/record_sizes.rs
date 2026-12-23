//! The size of each call record the record-size cap held (ADR-0057 §9), the
//! histogram `b2bua_call_record_bytes`.

use super::catalogue::caps::{CALL_RECORD_BYTES, RECORD_BYTES_BUCKETS};
use super::whole_histogram::WholeHistogram;
use super::B2buaMetrics;

#[derive(Debug, Default)]
pub(super) struct RecordSizes(WholeHistogram<{ RECORD_BYTES_BUCKETS.len() }>);

impl RecordSizes {
    /// Write the histogram.
    pub(super) fn render(&self, s: &mut String) {
        self.0.render(&CALL_RECORD_BYTES, &RECORD_BYTES_BUCKETS, s);
    }
}

impl B2buaMetrics {
    /// A held write's record encoded to a body of `bytes`.
    pub fn observe_call_record_bytes(&self, bytes: u64) {
        self.inner.record_sizes.0.observe(&RECORD_BYTES_BUCKETS, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The histogram reads from the first scrape, then counts each record in
    /// every bucket at or above its size.
    #[test]
    fn each_record_is_counted_at_and_above_its_size() {
        let metrics = B2buaMetrics::new();
        assert!(metrics.prometheus_text().contains("b2bua_call_record_bytes_count 0"));
        metrics.observe_call_record_bytes(6_000);
        metrics.observe_call_record_bytes(2_000_000);
        let text = metrics.prometheus_text();
        assert!(text.contains("b2bua_call_record_bytes_bucket{le=\"4096\"} 0"), "{text}");
        assert!(text.contains("b2bua_call_record_bytes_bucket{le=\"16384\"} 1"), "{text}");
        assert!(text.contains("b2bua_call_record_bytes_bucket{le=\"1048576\"} 1"), "{text}");
        assert!(text.contains("b2bua_call_record_bytes_bucket{le=\"4194304\"} 2"), "{text}");
        assert!(text.contains("b2bua_call_record_bytes_sum 2006000"), "{text}");
        assert!(text.contains("b2bua_call_record_bytes_count 2"), "{text}");
    }
}
