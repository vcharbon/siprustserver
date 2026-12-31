use super::*;

const ONE: fn(&u32) -> Option<usize> = |_| Some(1);

/// `calls` waiting, requests of at most `max`.
fn order(max: usize, calls: std::ops::Range<u32>) -> SendOrder<u32> {
    let mut order = SendOrder::new(max);
    calls.for_each(|call| order.add(call));
    order
}

#[tokio::test(start_paused = true)]
async fn a_request_is_bounded_in_calls_and_in_bytes_and_carries_at_least_one() {
    for (bytes, carried) in [
        ([1; 5], 3),
        ([MAX_BYTES, 1, 1, 1, 1], 1),
        ([MAX_BYTES - 1, 1, 1, 1, 1], 2),
        ([MAX_BYTES * 2, 1, 1, 1, 1], 1),
    ] {
        let mut order = order(3, 0..5);
        let sent = order.take(|call| Some(bytes[*call as usize])).unwrap();
        assert_eq!(sent.len(), carried, "{bytes:?}");
    }
    assert_eq!(order(3, 0..0).take(ONE), None);
}

/// The failed go behind the call never sent that waited then, an eighth of
/// them a request, and before one queued since.
#[tokio::test(start_paused = true)]
async fn what_got_no_answer_waits_behind_the_rest_in_smaller_requests() {
    let mut order = order(16, 0..17);
    assert_eq!(order.take(ONE).unwrap().len(), 16);
    order.unanswered(Duration::ZERO);
    assert_eq!(order.take(ONE), None, "nothing leaves before the backoff");
    assert_eq!(order.next(), Next::At(Instant::now() + BACKOFF_INITIAL));
    tokio::time::advance(BACKOFF_INITIAL).await;
    order.add(17);
    let mut sent = Vec::new();
    while let Some(calls) = order.take(ONE) {
        order.answered();
        sent.push(calls);
    }
    let pairs: Vec<Vec<u32>> = (0..8).map(|n| vec![2 * n, 2 * n + 1]).collect();
    assert_eq!(sent, [vec![vec![16, 17]], pairs].concat());
}

/// The call that never draws an answer waits its own backoffs, up to the
/// longest: a call queued meanwhile leaves at once.
#[tokio::test(start_paused = true)]
async fn a_call_alone_backs_off_apart_from_the_others() {
    let mut order = order(8, 0..1);
    for (nth, wait) in [200, 400, 800, 1_600, 3_200, 5_000, 5_000].into_iter().enumerate() {
        assert_eq!(order.take(ONE), Some(vec![0]));
        order.unanswered(Duration::ZERO);
        let ended = Instant::now() + Duration::from_millis(wait);
        assert_eq!(order.next(), Next::At(ended));
        if nth > 0 {
            let later = 10 + nth as u32;
            order.add(later);
            assert_eq!(order.take(ONE), Some(vec![later]));
            order.answered();
        }
        tokio::time::advance(Duration::from_millis(wait)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_refused_alone_is_given_up_the_third_time_and_several_go_again_at_once() {
    let mut order = order(2, 0..2);
    order.take(ONE);
    assert_eq!(order.refused(Duration::ZERO), None);
    assert_eq!(order.next(), Next::Now);
    for given_up in [None, None, Some(0)] {
        assert_eq!(order.take(ONE), Some(vec![0]));
        assert_eq!(order.refused(Duration::ZERO), given_up);
        if given_up.is_none() {
            assert_eq!(order.take(ONE), None, "a backoff");
            order.hurry();
            assert_eq!(order.take(ONE), Some(vec![1]));
            order.unanswered(Duration::ZERO);
            order.hurry();
        }
    }
}

/// A call its owner dropped is not sent, and an order left with none waits for
/// nothing.
#[tokio::test(start_paused = true)]
async fn a_call_dropped_by_its_owner_is_skipped() {
    let mut order = order(8, 0..4);
    order.remove(&0);
    assert_eq!(order.take(ONE), Some(vec![1, 2, 3]));
    order.unanswered(Duration::ZERO);
    order.hurry();
    assert_eq!(order.take(|call| (*call == 3).then_some(1)), Some(vec![3]));
    order.answered();
    assert_eq!((order.take(ONE), order.next()), (None, Next::Never));
}

/// The breaker's close: what the outage left unanswered is one request again,
/// but what its owner dropped.
#[tokio::test(start_paused = true)]
async fn the_limiter_back_clears_what_its_outage_left() {
    let mut order = order(8, 0..8);
    for _ in 0..3 {
        order.take(ONE);
        order.unanswered(Duration::ZERO);
        order.hurry();
    }
    order.limiter_is_back(|call| *call != 5);
    assert_eq!(order.take(ONE), Some(vec![0, 1, 2, 3, 4, 6, 7]));
}
