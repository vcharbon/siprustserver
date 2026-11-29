use super::*;

const OPEN_FOR: Duration = Duration::from_secs(5);

fn breaker() -> OpenBreaker {
    OpenBreaker::new(3, OPEN_FOR)
}

/// `misses` openings tried and missed, now.
fn miss(breaker: &OpenBreaker, misses: usize) {
    for _ in 0..misses {
        breaker.attempt(Instant::now()).expect("tried").missed(Instant::now());
    }
}

#[tokio::test(start_paused = true)]
async fn a_run_of_misses_opens_it_and_every_opening_is_refused_for_its_open_time() {
    let breaker = breaker();
    miss(&breaker, 2);
    assert!(!breaker.is_open(Instant::now()), "two misses of three");
    miss(&breaker, 1);
    assert!(breaker.attempt(Instant::now()).is_none(), "refused at once");
    tokio::time::advance(OPEN_FOR - Duration::from_millis(1)).await;
    assert!(breaker.attempt(Instant::now()).is_none(), "refused until its open time ends");
}

#[tokio::test(start_paused = true)]
async fn an_answer_ends_the_run_of_misses() {
    let breaker = breaker();
    miss(&breaker, 2);
    breaker.attempt(Instant::now()).expect("tried").answered();
    miss(&breaker, 2);
    assert!(breaker.attempt(Instant::now()).is_some(), "two misses in a row, not four");
}

#[tokio::test(start_paused = true)]
async fn past_its_open_time_one_trial_is_tried_alone_and_its_answer_closes_it() {
    let breaker = breaker();
    miss(&breaker, 3);
    tokio::time::advance(OPEN_FOR).await;
    let trial = breaker.attempt(Instant::now()).expect("the trial");
    assert!(breaker.attempt(Instant::now()).is_none(), "one trial at a time");
    trial.answered();
    for _ in 0..3 {
        breaker.attempt(Instant::now()).expect("closed").answered();
    }
    miss(&breaker, 2);
    assert!(breaker.attempt(Instant::now()).is_some(), "closed: a fresh run of misses");
}

#[tokio::test(start_paused = true)]
async fn a_trial_missed_opens_it_again_for_its_open_time() {
    let breaker = breaker();
    miss(&breaker, 3);
    tokio::time::advance(OPEN_FOR).await;
    breaker.attempt(Instant::now()).expect("the trial").missed(Instant::now());
    assert!(breaker.attempt(Instant::now()).is_none(), "open again");
    tokio::time::advance(OPEN_FOR).await;
    assert!(breaker.attempt(Instant::now()).is_some(), "another trial");
}

#[tokio::test(start_paused = true)]
async fn an_opening_ended_neither_way_neither_counts_nor_holds_the_trial() {
    let breaker = breaker();
    miss(&breaker, 2);
    drop(breaker.attempt(Instant::now()).expect("tried"));
    assert!(breaker.attempt(Instant::now()).is_some(), "the cut opening is no miss");
    miss(&breaker, 1);
    tokio::time::advance(OPEN_FOR).await;
    drop(breaker.attempt(Instant::now()).expect("the trial"));
    assert!(breaker.attempt(Instant::now()).is_some(), "the next opening tries again");
}
