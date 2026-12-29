//! What a call keeps of its draw ([`Only`]).

use super::*;
use crate::only::pieces;

/// Every signalling dimension a perturbation draws, on each call.
fn every_dimension() -> FuzzConfig {
    let mut config = FuzzConfig { all_chars: true, ..FuzzConfig::default() };
    config.rates.state("signalling=100").expect("a rate");
    [Dim::PrackHold, Dim::AckHold].into_iter().fold(config, |c, d| c.with(d, 30))
}

/// Each piece of a draw is a word that keeps it alone; kept alone it is drawn
/// as it was, and all of them together are the whole draw.
#[tokio::test(start_paused = true)]
async fn a_piece_of_a_draw_is_kept_alone_as_it_was_drawn() {
    let (h, alice, bob) = agents("callfuzz-only").await;
    let env = env(&alice, &bob, "t");
    let config = every_dimension();
    let drawn = |seed, words: &[String]| {
        let only = Only::parse(words).unwrap_or_else(|why| panic!("seed {seed}: {why}"));
        let mut call = basic(&env);
        let mut notes = Vec::new();
        perturb(&mut Rng::new(seed), &mut call, &FuzzConfig { only, ..config }, &mut notes);
        (notes.join(" "), invite_plan(&call))
    };
    let mut seen = std::collections::BTreeSet::new();
    for seed in 0..48 {
        let (whole, _) = drawn(seed, &[]);
        let held = pieces(&whole);
        assert_eq!(pieces(&drawn(seed, &held).0), held, "seed {seed}: {whole}");
        for piece in held {
            let (alone, _) = drawn(seed, std::slice::from_ref(&piece));
            assert_eq!(pieces(&alone), [piece.as_str()], "seed {seed}: {whole}");
            seen.insert(piece);
        }
    }
    assert!(seen.len() > 60, "{seen:?}");
    h.finish().await;
}

/// The INVITE holds what its draw still names, and nothing where none is kept.
#[tokio::test(start_paused = true)]
async fn what_is_not_kept_is_out_of_the_invite() {
    let (h, alice, bob) = agents("callfuzz-only-invite").await;
    let env = env(&alice, &bob, "t");
    let built = |seed, words: &[&str]| {
        let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
        let only = Only::parse(&words).unwrap();
        let mut call = basic(&env);
        let config = FuzzConfig { only, ..every_dimension() };
        perturb(&mut Rng::new(seed), &mut call, &config, &mut Vec::new());
        call
    };
    let plain = basic(&env);
    let mut folded = 0;
    for seed in 0..48 {
        let none = built(seed, &["none"]);
        assert_eq!(goals(&none), goals(&plain), "seed {seed}");
        let plan = invite_plan(&built(seed, &["head:fold"]));
        assert_eq!(plan.headers, invite_headers(&plain), "seed {seed}");
        let presented = &plan.presentation;
        assert_eq!((&presented.from_display, &presented.to_display), (&None, &None), "seed {seed}");
        assert!(presented.name_forms.is_empty(), "seed {seed}");
        folded += usize::from(plan.presentation.head_quirks.label() == "fold");
    }
    assert!(folded > 5, "{folded} of 48 fold");
    h.finish().await;
}
