//! [`OpenDurations`]: a semi-open family's histograms of durations, one a label set
//! observed.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use metric_catalogue::Family;

use crate::Durations;

/// A semi-open histogram family's rows, under one set of `N` buckets. The code or a
/// protocol bounds its label sets: it has no cap.
#[derive(Debug)]
pub struct OpenDurations<const N: usize> {
    family: &'static Family,
    bounds: &'static [f64; N],
    rows: Mutex<BTreeMap<Vec<String>, Durations<N>>>,
}

impl<const N: usize> OpenDurations<N> {
    /// The rows of `family` under the buckets of `bounds`, none observed.
    pub fn new(family: &'static Family, bounds: &'static [f64; N]) -> Self {
        Self { family, bounds, rows: Mutex::default() }
    }

    /// Count `elapsed` in the row `values`.
    pub fn observe(&self, values: &[&str], elapsed: Duration) {
        let key = values.iter().map(|value| (*value).to_owned()).collect();
        crate::poison::locked(&self.rows).entry(key).or_default().observe(self.bounds, elapsed);
    }

    /// Append the family, its rows ordered by their label values.
    pub fn render(&self, out: &mut String) {
        let rows: Vec<_> = crate::poison::locked(&self.rows)
            .iter()
            .map(|(values, row)| (values.clone(), row.value(self.bounds)))
            .collect();
        self.family.render_histogram_rows(out, rows);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use metric_catalogue::{Dim, Labels};

    const SENT: Family =
        Family::histogram("sent_seconds", Labels::Product(&[Dim::new("peer", &[])]), "sent")
            .semi_open();

    #[test]
    fn each_label_set_observed_has_its_own_buckets_in_order() {
        let rows = OpenDurations::new(&SENT, &[0.01, 0.1]);
        rows.observe(&["b"], Duration::from_millis(50));
        rows.observe(&["a"], Duration::from_millis(5));
        rows.observe(&["a"], Duration::from_millis(500));
        let mut out = String::new();
        rows.render(&mut out);
        let expected = "# HELP sent_seconds sent\n# TYPE sent_seconds histogram\n\
                        sent_seconds_bucket{peer=\"a\",le=\"0.01\"} 1\n\
                        sent_seconds_bucket{peer=\"a\",le=\"0.1\"} 1\n\
                        sent_seconds_bucket{peer=\"a\",le=\"+Inf\"} 2\n\
                        sent_seconds_sum{peer=\"a\"} 0.505\nsent_seconds_count{peer=\"a\"} 2\n\
                        sent_seconds_bucket{peer=\"b\",le=\"0.01\"} 0\n\
                        sent_seconds_bucket{peer=\"b\",le=\"0.1\"} 1\n\
                        sent_seconds_bucket{peer=\"b\",le=\"+Inf\"} 1\n\
                        sent_seconds_sum{peer=\"b\"} 0.05\nsent_seconds_count{peer=\"b\"} 1\n";
        assert_eq!(out, expected);
    }
}
