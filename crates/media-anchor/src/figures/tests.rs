use super::*;

/// A count of `n` and up, no two alike.
fn counted(n: u64) -> Figures {
    let flow = |at: u64| Flow { packets: n + at, bytes: n + at + 1 };
    let counters = SideCounters {
        received: flow(1),
        received_rtcp: flow(3),
        sent: flow(5),
        sent_rtcp: flow(7),
        dropped_strict_source: n + 9,
        dropped_not_stated: n + 10,
        dropped_no_destination: n + 11,
        dropped_withheld: n + 12,
        dropped_malformed: n + 13,
        dropped_not_authentic: n + 14,
        dropped_replayed: n + 15,
        dropped_key_spent: n + 16,
        unsealed: Unseals {
            withdrawn: n + 17,
            malformed: n + 18,
            repeated: n + 19,
            unconfirmed: n + 20,
            key_spent: n + 21,
        },
    };
    let status = RelayStatus {
        counters: RelayCounters { dropped_unknown_port: n + 22, sessions: 2, free_pairs: 5 },
        send_errors: n + 23,
        stale_arrivals: n + 24,
        overflowed: n + 25,
        panics: n + 26,
        notices_dropped: n + 27,
        opened: n + 28,
        released: n + 29,
        gone: n + 30,
    };
    let on = InterfaceStatus { name: "core".to_owned(), pairs: 8, free_pairs: 5, counters };
    Figures { status, interfaces: vec![on] }
}

/// Every number of `figures`, in the order it is printed.
fn numbers(figures: &Figures) -> Vec<u64> {
    let text = format!("{figures:?}");
    let numbers = text.split(|c: char| !c.is_ascii_digit()).filter(|number| !number.is_empty());
    numbers.map(|number| number.parse().unwrap()).collect()
}

#[test]
fn each_counter_goes_on_from_the_runs_before_and_what_is_held_is_the_last_ones() {
    let (before, next) = (counted(100).held_nothing(), counted(1_000));
    let sum = before.then(&next);
    assert_eq!((sum.status.counters.sessions, sum.interfaces[0].free_pairs), (2, 5));
    let held = numbers(&next).into_iter().zip(numbers(&before)).zip(numbers(&sum));
    for ((next, before), sum) in held {
        assert!(sum == next + before || (next < 10 && sum == next), "{next} {before} {sum}");
    }
}

#[test]
fn no_counter_of_a_run_falls_and_what_is_held_is_the_later_readings() {
    let (high, mut low) = (counted(1_000), counted(100).held_nothing());
    low.status.gone = 5_000;
    let kept = high.no_lower(&low);
    let expected = Figures {
        status: RelayStatus { gone: 5_000, ..high.status },
        interfaces: high.interfaces.clone(),
    };
    assert_eq!(kept, expected.held_nothing());
}
