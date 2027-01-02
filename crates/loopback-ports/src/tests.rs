use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, UdpSocket};
use std::process::{Command, Stdio};

use super::*;

/// `ports` handed out one per call, in order.
fn sequence(ports: &[u16]) -> impl FnMut() -> u16 + '_ {
    let mut next = ports.iter();
    move || *next.next().expect("the test supplies enough candidates")
}

/// A loopback port this test holds a TCP listener and a UDP socket on, so no pick can bind it.
fn taken() -> (u16, TcpListener, UdpSocket) {
    for _ in 0..TRIES {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a TCP listener");
        let port = tcp.local_addr().expect("its address").port();
        if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            return (port, tcp, udp);
        }
    }
    panic!("no port free on both TCP and UDP");
}

#[test]
fn picks_one_distinct_loopback_address_per_kind_below_the_ephemeral_range() {
    let kinds = [Kind::Udp, Kind::Tcp, Kind::Tcp];
    let picked = free_addresses(&kinds).expect("three free addresses");
    let low = ephemeral_low().expect("the ephemeral range");
    let (floor, _) = range_below(low).expect("a range below it");
    assert_eq!(picked.len(), 3);
    for at in &picked {
        assert!(at.ip().is_loopback(), "{at} is on loopback");
        assert!(at.port() < low, "{at} lies below the ephemeral range, from {low}");
        assert!(at.port() >= floor, "{at} lies from the floor {floor} up");
    }
    let ports: Vec<u16> = picked.iter().map(SocketAddr::port).collect();
    assert!(ports[1] != ports[2], "the two TCP addresses differ: {ports:?}");
}

#[test]
fn every_picked_port_is_released_when_the_pick_returns() {
    let kinds = [Kind::Udp, Kind::Tcp];
    let picked = free_addresses(&kinds).expect("two free addresses");
    UdpSocket::bind(picked[0]).expect("the UDP port binds again");
    TcpListener::bind(picked[1]).expect("the TCP port binds again");
}

#[test]
fn a_taken_port_is_skipped_for_the_next_candidate() {
    let (busy, _tcp, _udp) = taken();
    let free = free_addresses(&[Kind::Tcp, Kind::Tcp]).expect("two free ports");
    let candidates = [busy, free[0].port(), busy, free[1].port()];
    let picked =
        pick(&[Kind::Udp, Kind::Tcp], sequence(&candidates), |_| Ok(true)).expect("the free ports");
    assert_eq!(
        picked.iter().map(SocketAddr::port).collect::<Vec<_>>(),
        [free[0].port(), free[1].port()]
    );
}

/// A UDP and a TCP socket can share a port, so only the repeat check refuses the second `first`.
#[test]
fn a_port_an_earlier_address_took_is_not_picked_again() {
    let free = free_addresses(&[Kind::Tcp, Kind::Tcp]).expect("two free ports");
    let (first, second) = (free[0].port(), free[1].port());
    let picked = pick(&[Kind::Udp, Kind::Tcp], sequence(&[first, first, second]), |_| Ok(true))
        .expect("two ports");
    assert_eq!(picked.iter().map(SocketAddr::port).collect::<Vec<_>>(), [first, second]);
}

/// The pick's second candidate is drawn while the first address's socket still holds its port.
#[test]
fn a_picked_port_stays_held_until_the_last_address_is_picked() {
    let free = free_addresses(&[Kind::Udp, Kind::Udp]).expect("two free ports");
    let (first, second) = (free[0], free[1]);
    let mut drawn = 0;
    let candidate = || {
        drawn += 1;
        if drawn == 1 {
            return first.port();
        }
        assert!(UdpSocket::bind(first).is_err(), "{first} is held while the pick runs");
        second.port()
    };
    let picked = pick(&[Kind::Udp, Kind::Udp], candidate, |_| Ok(true)).expect("two ports");
    assert_eq!(picked, [first, second]);
    UdpSocket::bind(first).expect("released once the pick returns");
}

#[test]
fn a_pick_finding_no_free_port_fails_naming_its_kind() {
    let (busy, _tcp, _udp) = taken();
    let error = pick(&[Kind::Tcp], || busy, |_| Ok(true)).expect_err("the only candidate is taken");
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    assert!(error.to_string().contains("Tcp"), "{error}");
}

#[test]
fn a_claimed_port_is_skipped_and_a_claim_that_fails_ends_the_pick_with_its_error() {
    let free = free_addresses(&[Kind::Tcp, Kind::Tcp]).expect("two free ports");
    let (held, next) = (free[0].port(), free[1].port());
    let picked =
        pick(&[Kind::Tcp], sequence(&[held, next]), |port| Ok(port != held)).expect("the next");
    assert_eq!(picked, [free[1]]);
    let out_of_files = || io::Error::from_raw_os_error(24);
    let error = pick(&[Kind::Tcp], || next, |_| Err(out_of_files())).expect_err("no claim made");
    assert_eq!(error.raw_os_error(), Some(24), "{error}");
}

/// On Linux alone a claim is refused.
#[test]
#[cfg(target_os = "linux")]
fn a_port_this_process_picked_is_told_held_not_an_error() {
    let port = free_addresses(&[Kind::Udp]).expect("a free address")[0].port();
    assert!(!claimed(port).expect("a held claim is no error"));
}

#[test]
fn the_range_starts_at_the_floor_or_at_the_first_unprivileged_port() {
    assert_eq!(range_below(32_768).expect("a range"), (FLOOR, 32_768));
    assert_eq!(range_below(FLOOR + SPAN).expect("a range"), (FLOOR, FLOOR + SPAN));
    assert_eq!(range_below(FLOOR + SPAN - 1).expect("a range"), (UNPRIVILEGED, FLOOR + SPAN - 1));
    assert_eq!(range_below(5000).expect("a range"), (UNPRIVILEGED, 5000));
    let error = range_below(UNPRIVILEGED + SPAN - 1).expect_err("too few ports below 2023");
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
}

/// Set in the processes [`no_port_is_handed_to_two_processes_that_run_together`] starts.
const AS_PICKER: &str = "LOOPBACK_PORTS_TEST_PICKER";

/// How many ports each of those processes picks, one pick a port.
const PICKS: usize = 300;

/// A picker process: its ports written one a line, then held for until its input closes.
fn run_as_picker() {
    for _ in 0..PICKS {
        println!("port {}", free_addresses(&[Kind::Udp]).expect("a free address")[0].port());
    }
    io::stdin().lines().for_each(drop);
}

/// Four processes pick 300 ports each and all run until the last is read: of
/// 1200 ports drawn at random in this range, over 20 would repeat.
#[test]
fn no_port_is_handed_to_two_processes_that_run_together() {
    if std::env::var_os(AS_PICKER).is_some() {
        return run_as_picker();
    }
    let this = "tests::no_port_is_handed_to_two_processes_that_run_together";
    let mut pickers: Vec<_> = (0..4)
        .map(|_| {
            Command::new(std::env::current_exe().expect("this test binary"))
                .args([this, "--exact", "--nocapture"])
                .env(AS_PICKER, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("a picker")
        })
        .collect();
    let handed: Vec<String> = pickers
        .iter_mut()
        .flat_map(|picker| {
            let lines = BufReader::new(picker.stdout.as_mut().expect("its output")).lines();
            lines
                .map(|line| line.expect("a line"))
                .filter(|line| line.contains("port "))
                .take(PICKS)
                .collect::<Vec<_>>()
        })
        .collect();
    for mut picker in pickers {
        assert!(picker.wait().expect("its end").success());
    }
    let ports: HashSet<&str> =
        handed.iter().filter_map(|line| line.split("port ").nth(1)).collect();
    assert_eq!(handed.len(), 4 * PICKS);
    assert_eq!(ports.len(), handed.len(), "a port was handed to two processes");
}
