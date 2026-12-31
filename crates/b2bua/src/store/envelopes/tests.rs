use super::*;

fn to(backup: &str, gen: i64) -> CallTopology {
    CallTopology::new("w0", backup, gen, 0)
}

/// The calls of `backup`, taken two at a time.
fn walked(envelopes: &Envelopes, backup: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    loop {
        let after = all.last().map(String::as_str);
        let slice: Vec<_> =
            envelopes.backed_past(backup, after, 2).map(|(r, _)| r.clone()).collect();
        assert!(slice.len() <= 2, "{slice:?}");
        if slice.is_empty() {
            return all;
        }
        all.extend(slice);
    }
}

#[test]
fn a_walk_takes_each_call_of_its_backup_once() {
    let mut envelopes = Envelopes::default();
    for (call_ref, backup) in [("c", "w1"), ("a", "w1"), ("x", "w2"), ("b", "w1")] {
        envelopes.insert(call_ref, to(backup, 1));
    }
    assert_eq!(walked(&envelopes, "w1"), ["a", "b", "c"]);
    assert_eq!(walked(&envelopes, "w2"), ["x"]);
    assert!(walked(&envelopes, "w3").is_empty());
}

#[test]
fn a_call_is_listed_under_the_backup_its_envelope_names_now() {
    let mut envelopes = Envelopes::default();
    envelopes.insert("a", to("w1", 1));
    envelopes.insert("a", to("w1", 2));
    assert_eq!((envelopes.len(), envelopes.listed()), (1, 1));
    assert_eq!(envelopes.get("a").map(|t| t.gen), Some(2), "the counters are the last written");
    envelopes.insert("a", to("w2", 3));
    assert_eq!(walked(&envelopes, "w2"), ["a"]);
    assert!(walked(&envelopes, "w1").is_empty(), "no longer the first one's");
    envelopes.insert("b", to("w1", 1));
    assert_eq!(envelopes.drop_orphans(|call_ref| call_ref == "b"), 1);
    assert_eq!((envelopes.len(), envelopes.listed()), (1, 1));
    envelopes.remove("b");
    assert_eq!((envelopes.len(), envelopes.listed()), (0, 0));
}
