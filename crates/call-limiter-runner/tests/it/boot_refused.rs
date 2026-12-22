//! A boot that cannot serve ends the process with exit code 1.

use std::net::TcpListener;

use crate::process::{free_address, Runner};

#[test]
fn a_listen_value_that_is_no_address_exits_1() {
    assert_eq!(Runner::spawn("limiter:8080").refused().code(), Some(1));
}

#[test]
fn a_port_already_bound_exits_1() {
    let taken = TcpListener::bind(free_address()).unwrap();
    let listen = taken.local_addr().unwrap().to_string();
    assert_eq!(Runner::spawn(&listen).refused().code(), Some(1));
}
