//! The deployed process's `/metrics` against the runner's catalogue.

use call_limiter_runner::metrics_body::CATALOGUE;
use http_net::{HttpRequest, HttpTransport, RealHttpNetwork};

use crate::process::{free_address, Runner};

#[tokio::test]
async fn the_served_body_holds_its_catalogue_exactly() {
    let addr = free_address();
    let _runner = Runner::listening(addr);
    let scrape = RealHttpNetwork::new().request(addr, HttpRequest::get("/metrics")).await.unwrap();
    assert_eq!(scrape.status, 200);
    let text = String::from_utf8(scrape.body).unwrap();
    if let Err(mismatches) = CATALOGUE.check(&text) {
        panic!("{mismatches:#?}\n{text}");
    }
}
