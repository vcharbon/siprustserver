//! What the breaker's rule costs grows with the requests that end, never with
//! the requests it keeps times those that end.

use std::sync::Arc;
use std::time::Duration;

use http_net::backend::WindowBreaker;
use http_net::BreakerConfig;
use insn_counter::least_of_three;
use tokio::time::Instant;

/// Sends `n` requests for one asker, then ends each without an answer, all
/// inside one window: the rule is evaluated at each end over the `n` kept.
fn one_asker_unanswered(n: usize) {
    let now = Instant::now();
    let mut breaker = WindowBreaker::new(&BreakerConfig::probing("/health"));
    let asker: Arc<str> = Arc::from("a84b4c76e66710@client.example.com");
    let requests: Vec<_> = (0..n).map(|_| breaker.sent(now, Some(asker.clone()))).collect();
    let end = now + Duration::from_millis(100);
    for request in requests {
        assert!(!breaker.unanswered(request, end), "one asker never opens it");
    }
}

/// Four times the requests of one asker cost at most five times the
/// instructions: linear, with a quarter of slack.
#[test]
fn the_requests_of_one_asker_are_counted_in_linear_time() {
    let cost = |n: usize| {
        least_of_three(|| one_asker_unanswered(n)).expect("a user-space instruction counter")
    };
    let (few, many) = (cost(400), cost(1600));
    assert!(many <= 5 * few, "{few} instructions over 400 requests, {many} over 1600");
}
