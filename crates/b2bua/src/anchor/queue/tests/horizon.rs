//! The bounds' give-up horizon ([`RelayBounds::give_up_horizon`]) is where
//! the queue stops awaiting a command the relay never answers, at its
//! worst: the relay answers another name, so the command is held to its own
//! failures, and the retry bound puts the failure before the last 1 ms
//! inside it.

use super::*;

#[tokio::test(start_paused = true)]
async fn a_command_never_answered_is_awaited_until_the_give_up_horizon_of_its_first_send() {
    let port = Arc::new(Scripted::default());
    port.hung.lock().unwrap().insert("a".to_string());
    let bounds = RelayBounds {
        retry: Duration::from_millis(11_201),
        send: Duration::from_secs(1),
        ..RelayBounds::default()
    };
    let horizon = bounds.give_up_horizon();
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(release("a"));
    settle().await;
    advance_settled(Duration::from_millis(1_100)).await;
    queue.push(far("b", AnchorSideId::Caller, 49180));
    settle().await;
    advance_settled(Duration::from_millis(100)).await;
    assert_eq!(port.times(&far("b", AnchorSideId::Caller, 49180)), 1, "b is answered");

    advance_settled(horizon - Duration::from_millis(1_202)).await;
    assert_eq!(queue.commands(), 1, "the last send of a is awaited 2 ms before the horizon");
    assert_eq!(given_up(&queue), (0, 0));
    let sends = port.times(&release("a"));
    advance_settled(Duration::from_millis(2)).await;
    assert_eq!(queue.commands(), 0, "given up at the horizon");
    assert_eq!(given_up(&queue), (1, 0));
    assert_eq!(port.times(&release("a")), sends, "nothing sent past the horizon");
}

/// A release given up is told the port, one never sent as one that was, and
/// at a planned exit as at the retry bound; a statement given up is not.
#[tokio::test(start_paused = true)]
async fn a_release_given_up_is_told_the_port_sent_or_not() {
    let port = Arc::new(Scripted::default());
    let names: Vec<String> = ('a'..='l').map(|name| name.to_string()).collect();
    port.hung.lock().unwrap().extend(names.iter().cloned());
    let bounds = RelayBounds {
        retry: Duration::from_secs(5),
        send: Duration::from_secs(1),
        in_flight: 1,
        ..RelayBounds::default()
    };
    let queue = idle(&port, bounds);
    start(&queue);
    for name in &names {
        queue.push(release(name));
    }
    queue.push(far("m", AnchorSideId::Caller, 49180));
    settle().await;
    advance_settled(Duration::from_secs(60)).await;
    assert_eq!(given_up(&queue), (12, 1));
    assert!(port.names().len() < names.len(), "a relay that answers nothing is sent few of them");
    let told = || {
        let mut told = port.given_up.lock().unwrap().clone();
        told.sort();
        told
    };
    assert_eq!(told(), names);
    port.hung.lock().unwrap().insert("n".to_string());
    queue.push(release("n"));
    queue.flush(Duration::from_millis(10)).await;
    assert_eq!(told().last().map(String::as_str), Some("n"));
}
