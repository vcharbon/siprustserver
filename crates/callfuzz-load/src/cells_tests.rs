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

#[test]
fn two_runs_of_one_seed_draw_the_same_calls_and_a_seed_replays_its_own() {
    let run = |run_seed, call_seed| {
        let config = FuzzConfig { run_seed, call_seed, ..FuzzConfig::default() };
        Cells::new(&Filter::default(), config, true).unwrap()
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
