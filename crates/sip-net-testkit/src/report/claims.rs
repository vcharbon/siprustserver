//! The index the wire projection pairs a recording's halves through: records
//! grouped by key, from which a claim takes the first unclaimed record of its
//! key at or after a stamp.

use std::collections::HashMap;
use std::hash::Hash;

/// Records grouped by key, each group in the order its records were added. A
/// claim on a key takes the first record of the group, in that order, that
/// no earlier claim took and whose stamp is at least the claim's bound; the
/// stamps need not follow the order. A claim costs one lookup and a descent
/// as deep as the logarithm of its group's size.
pub(super) struct Claims<K> {
    groups: HashMap<K, Group>,
}

/// One key's records: their ids in insertion order, and over them a tree in
/// which each node holds the greatest stamp of the unclaimed records below
/// it, `None` when every one is claimed. Node 1 is the root, node `n` has
/// children `2n` and `2n + 1`, and record `i` is leaf `leaves + i`.
struct Group {
    ids: Vec<usize>,
    greatest: Vec<Option<u64>>,
}

impl<K: Hash + Eq> Claims<K> {
    /// The index of `records`, each a key, a stamp and the id a claim returns.
    pub(super) fn new(records: impl IntoIterator<Item = (K, u64, usize)>) -> Self {
        let mut by_key: HashMap<K, Vec<(u64, usize)>> = HashMap::new();
        for (key, stamp, id) in records {
            by_key.entry(key).or_default().push((stamp, id));
        }
        let groups = by_key.into_iter().map(|(key, records)| (key, Group::new(&records))).collect();
        Claims { groups }
    }

    /// The id of the first unclaimed record of `key` stamped at least
    /// `at_least`, now claimed; `None` when there is none.
    pub(super) fn claim(&mut self, key: &K, at_least: u64) -> Option<usize> {
        self.groups.get_mut(key)?.claim(at_least)
    }
}

impl Group {
    fn new(records: &[(u64, usize)]) -> Self {
        let leaves = records.len().next_power_of_two();
        let mut greatest = vec![None; 2 * leaves];
        for (i, (stamp, _)) in records.iter().enumerate() {
            greatest[leaves + i] = Some(*stamp);
        }
        for node in (1..leaves).rev() {
            greatest[node] = greatest[2 * node].max(greatest[2 * node + 1]);
        }
        Group { ids: records.iter().map(|(_, id)| *id).collect(), greatest }
    }

    fn claim(&mut self, at_least: u64) -> Option<usize> {
        let leaves = self.greatest.len() / 2;
        if self.greatest[1] < Some(at_least) {
            return None;
        }
        let mut node = 1;
        while node < leaves {
            node *= 2;
            if self.greatest[node] < Some(at_least) {
                node += 1;
            }
        }
        self.greatest[node] = None;
        let mut parent = node / 2;
        while parent >= 1 {
            self.greatest[parent] = self.greatest[2 * parent].max(self.greatest[2 * parent + 1]);
            parent /= 2;
        }
        self.ids.get(node - leaves).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(records: &[(&'static str, u64)]) -> Claims<&'static str> {
        Claims::new(records.iter().enumerate().map(|(id, (key, stamp))| (*key, *stamp, id)))
    }

    #[test]
    fn a_claim_takes_records_of_its_key_in_insertion_order_each_once() {
        let mut c = claims(&[("a", 1), ("b", 2), ("a", 3), ("a", 4)]);
        assert_eq!(c.claim(&"a", 0), Some(0));
        assert_eq!(c.claim(&"a", 0), Some(2));
        assert_eq!(c.claim(&"b", 0), Some(1));
        assert_eq!(c.claim(&"a", 0), Some(3));
        assert_eq!(c.claim(&"a", 0), None);
        assert_eq!(c.claim(&"b", 0), None);
        assert_eq!(c.claim(&"z", 0), None);
    }

    #[test]
    fn a_claim_skips_records_stamped_before_its_bound_and_leaves_them_unclaimed() {
        let mut c = claims(&[("a", 5), ("a", 9), ("a", 7)]);
        assert_eq!(c.claim(&"a", 8), Some(1));
        assert_eq!(c.claim(&"a", 8), None);
        assert_eq!(c.claim(&"a", 6), Some(2));
        assert_eq!(c.claim(&"a", 0), Some(0));
    }

    #[test]
    fn the_first_in_insertion_order_wins_over_the_least_stamp() {
        let mut c = claims(&[("a", 30), ("a", 10), ("a", 20)]);
        assert_eq!(c.claim(&"a", 15), Some(0));
        assert_eq!(c.claim(&"a", 15), Some(2));
        assert_eq!(c.claim(&"a", 15), None);
        assert_eq!(c.claim(&"a", 10), Some(1));
    }

    #[test]
    fn a_group_of_any_size_yields_every_record_once() {
        for len in 1..=9 {
            let records: Vec<(&'static str, u64)> = (0..len).map(|i| ("a", 100 - i)).collect();
            let mut c = claims(&records);
            let taken: Vec<_> = (0..len).filter_map(|_| c.claim(&"a", 0)).collect();
            assert_eq!(taken, (0..len as usize).collect::<Vec<_>>(), "group of {len}");
            assert_eq!(c.claim(&"a", 0), None, "group of {len}");
        }
    }
}
