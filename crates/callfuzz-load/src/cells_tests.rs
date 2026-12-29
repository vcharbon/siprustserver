use super::*;

#[test]
fn a_filter_keeps_and_leaves_out_the_values_it_names() {
    let filter = Filter::parse("xfer=none,talk=short,end!=ack-withheld|bye-before-ack").unwrap();
    let kept = filter.cells().unwrap();
    assert!(kept.iter().all(|c| {
        let text = c.to_string();
        text.contains("xfer=none")
            && text.contains("talk=short")
            && !text.contains("end=ack-withheld")
            && !text.contains("end=bye-before-ack")
    }));
    let all = Filter::default().cells().unwrap();
    assert!(kept.len() < all.len());
    assert_eq!(all.len(), generator::compatible_cells().len());
}

#[test]
fn a_word_no_cell_spells_is_refused() {
    assert_eq!(Filter::parse("then=dance"), Err("no cell states then=dance".into()));
    assert!(Filter::parse("talk").is_err());
    let nothing = Filter::parse("end=cancel-after-1xx,then=reinvite").unwrap();
    assert!(nothing.cells().is_err());
}

/// A `=` term states its dimension anew, a `!=` term leaves out more; the
/// base holds on every other dimension.
#[test]
fn a_term_on_a_dimension_of_the_base_replaces_or_adds() {
    let over = |filter: &str| {
        let base = Filter::parse("end!=prack-unanswered,talk=short").unwrap();
        let kept = Filter::parse(filter).unwrap().over(base).cells().unwrap();
        assert!(kept.iter().all(|cell| cell.talk == Talk::Short), "{filter}");
        [Ending::PrackUnanswered, Ending::AckWithheld, Ending::CallerBye]
            .map(|ending| kept.iter().any(|cell| cell.ending == ending))
    };
    assert_eq!(over("then=bye"), [false, true, true]);
    assert_eq!(over("end!=ack-withheld"), [false, false, true]);
    assert_eq!(over("end=ack-withheld|prack-unanswered"), [true, true, false]);
}

/// The shape binds one callee: a cell that transfers its call is never drawn,
/// and `xfer=none` states what already holds. A filter that keeps only such
/// cells is refused.
#[test]
fn a_cell_that_needs_a_party_the_shape_does_not_bind_is_left_out() {
    let cells = |filter: &str| {
        let filter = Filter::parse(filter).unwrap();
        Cells::new(&filter, FuzzConfig::default()).map(|cells| cells.cells)
    };
    let all = cells("").unwrap();
    assert!(all.iter().all(|cell| cell.transfer == Transferred::None));
    assert_eq!(all, cells("xfer=none").unwrap());
    for transferred in ["xfer=blind|declined", "end=notify-unanswered"] {
        let refused = cells(transferred).unwrap_err();
        assert!(refused.contains("a party fz_cell does not bind"), "{refused}");
    }
}

#[test]
fn two_runs_of_one_seed_draw_the_same_calls_and_a_seed_replays_its_own() {
    let run = |run_seed, call_seed| {
        let config = FuzzConfig { run_seed, call_seed, ..FuzzConfig::default() };
        Cells::new(&Filter::default(), config).unwrap()
    };
    let calls = |cells: &Cells| -> Vec<(u64, Cell)> {
        (0..50).map(|n| cells.seed_at(n)).map(|seed| (seed, cells.cell_of(seed))).collect()
    };
    let first = calls(&run(7, None));
    assert_eq!(first, calls(&run(7, None)));
    assert_ne!(first, calls(&run(8, None)));
    let (seed, cell) = first[31];
    assert_eq!(calls(&run(8, Some(seed)))[0], (seed, cell));
}
