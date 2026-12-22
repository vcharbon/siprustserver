//! The deployed process's `/metrics` against the runner's catalogue.

use call_limiter_runner::metrics_body::CATALOGUE;
use http_net::{HttpRequest, HttpTransport, RealHttpNetwork};

use crate::process::{free_address, Runner};

/// The `/metrics` body of a runner started for it.
async fn served_body() -> String {
    let addr = free_address();
    let _runner = Runner::listening(addr);
    let scrape = RealHttpNetwork::new().request(addr, HttpRequest::get("/metrics")).await.unwrap();
    assert_eq!(scrape.status, 200);
    String::from_utf8(scrape.body).unwrap()
}

/// The value of the unlabelled series `name` in `text`.
fn value(text: &str, name: &str) -> Option<f64> {
    text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
}

#[tokio::test]
async fn the_served_body_holds_its_catalogue_exactly() {
    let text = served_body().await;
    if let Err(mismatches) = CATALOGUE.check(&text) {
        panic!("{mismatches:#?}\n{text}");
    }
}

/// The process allocates through the jemalloc whose figures it serves, on the
/// defaults of ADR-0038: a jemalloc linked beside another allocator counts nothing.
#[tokio::test]
async fn the_served_allocator_figures_are_the_process_s_own() {
    let text = served_body().await;
    let allocated = value(&text, "jemalloc_allocated_bytes");
    assert!(allocated.is_some_and(|bytes| bytes > 0.0), "allocated {allocated:?}\n{text}");
    assert_eq!(value(&text, "jemalloc_opt_narenas"), Some(4.0));
}
