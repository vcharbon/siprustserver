//! The deployed process on SIGTERM: it stops serving and exits on its own, at
//! once. As a container's PID 1 a signal with no handler is ignored, so a
//! process that only dies of the default action would serve on until SIGKILL,
//! beside its replacement (two authoritative stores, ADR-0040).

use std::net::TcpStream;
use std::time::Duration;

use crate::process::{free_address, Runner};

/// Exit code 0, not death by the signal's default action, which PID 1 never
/// gets.
#[test]
fn sigterm_closes_the_port_and_exits_cleanly() {
    let addr = free_address();
    let mut runner = Runner::listening(addr);
    let held = TcpStream::connect(addr).unwrap();

    runner.terminate();
    let status = runner.exit_within(Duration::from_millis(500));
    assert!(status.success(), "the runner did not handle SIGTERM: {status:?}");
    assert!(TcpStream::connect(addr).is_err(), "the port still accepts after exit");
    drop(held);
}
