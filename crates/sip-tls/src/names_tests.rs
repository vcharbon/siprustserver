use super::*;

fn service(priority: u16, weight: u16, target: &str) -> Service {
    Service { priority, weight, port: 5061, target: target.to_string() }
}

#[test]
fn a_weight_draws_in_proportion_and_none_seldom() {
    let weights = [0, 10, 30];
    let drawn = |random| draw(&weights, random);
    assert_eq!(drawn(0), 0);
    assert!((1..=10).all(|random| drawn(random) == 1));
    assert!((11..=40).all(|random| drawn(random) == 2));
    assert_eq!(drawn(41), 0, "the draw begins again");
    assert_eq!(draw(&[0, 0], u64::MAX), 0);
}

#[test]
fn a_lower_priority_is_never_tried_before_a_higher_one() {
    let records = || {
        let all = [(20, 9, "c"), (10, 0, "a"), (10, 60_000, "b"), (30, 1, "d")];
        all.map(|(priority, weight, target)| service(priority, weight, target)).to_vec()
    };
    for _ in 0..200 {
        let ordered: Vec<_> = in_order(records()).into_iter().map(|one| one.target).collect();
        assert_eq!(ordered.len(), 4);
        assert_eq!(ordered[2..], ["c", "d"], "{ordered:?}");
    }
}

#[test]
fn an_address_that_is_no_hosts_is_not_tried() {
    let kept = |ip: &str| leads_to_a_host(&ip.parse().expect("an address"));
    for none in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1", "::ffff:0.0.0.0"] {
        assert!(!kept(none), "{none}");
    }
    assert!(kept("192.0.2.5") && kept("2001:db8::5"));
}
