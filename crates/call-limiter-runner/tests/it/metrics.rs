//! The deployed process's `/metrics` against the runner's catalogue.

use std::net::SocketAddr;

use call_limiter::wire::{AdmitEntry, RefreshCall, RefreshRequest};
use call_limiter_runner::metrics_body::CATALOGUE;
use http_net::{HttpRequest, HttpTransport, RealHttpNetwork};

use crate::process::{free_address, Runner};

/// The body the runner on `addr` answers to `request`, a 200.
async fn answered(addr: SocketAddr, request: HttpRequest) -> String {
    let answer = RealHttpNetwork::new().request(addr, request).await.unwrap();
    assert_eq!(answer.status, 200);
    String::from_utf8(answer.body).unwrap()
}

/// The value of the unlabelled series `name` in `text`.
fn value(text: &str, name: &str) -> Option<f64> {
    text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
}

#[tokio::test]
async fn the_served_body_holds_its_catalogue_exactly() {
    let addr = free_address();
    let _runner = Runner::listening(addr);
    let text = answered(addr, HttpRequest::get("/metrics")).await;
    if let Err(mismatches) = CATALOGUE.check(&text) {
        panic!("{mismatches:#?}\n{text}");
    }
}

/// The refresh that makes a limiter hold the 1,000 calls of `batch`, each with
/// one entry, and the bytes of their keys and ids.
fn calls_to_hold(batch: usize) -> (HttpRequest, usize) {
    let calls: Vec<RefreshCall> = (0..1000)
        .map(|n| RefreshCall {
            key: format!("{batch}-{n:0>200}"),
            change: 1,
            entries: vec![AdmitEntry { id: format!("{batch}-{n:0>60}"), limit: 1 }],
        })
        .collect();
    let bytes = calls.iter().map(|call| call.key.len() + call.entries[0].id.len()).sum();
    let body = serde_json::to_vec(&RefreshRequest { calls }).unwrap();
    (HttpRequest::post("/v1/refresh", body), bytes)
}

/// The process allocates through the jemalloc whose figures it serves, on the
/// defaults of ADR-0038: the calls it comes to hold show in the allocated
/// bytes. A jemalloc linked beside another allocator states its own few
/// kilobytes and its arenas, whatever the process holds.
#[tokio::test]
async fn the_served_allocator_figures_are_the_process_s_own() {
    let addr = free_address();
    let _runner = Runner::listening(addr);
    let before = answered(addr, HttpRequest::get("/metrics")).await;
    let mut held_bytes = 0;
    for batch in 0..4 {
        let (refresh, bytes) = calls_to_hold(batch);
        answered(addr, refresh).await;
        held_bytes += bytes;
    }
    let after = answered(addr, HttpRequest::get("/metrics")).await;

    let allocated = |text: &str| value(text, "jemalloc_allocated_bytes").unwrap();
    let grown = allocated(&after) - allocated(&before);
    assert!(grown >= held_bytes as f64, "allocated grew by {grown} for {held_bytes} bytes held");
    assert_eq!(value(&after, "jemalloc_opt_narenas"), Some(4.0));
}
