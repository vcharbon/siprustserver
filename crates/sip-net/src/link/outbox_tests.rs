use super::*;

fn given(message: &'static str) -> Given {
    Given { message: Bytes::from_static(message.as_bytes()), other: None }
}

/// An outbox that was given `messages` and whose writer wrote the first `written` of them.
async fn outbox(messages: &[&'static str], written: usize) -> Outbox {
    let outbox = Outbox::new(1_000);
    for message in messages {
        outbox.push(given(message)).expect("has room");
    }
    for _ in 0..written {
        let turn = outbox.next().await.expect("a message waits");
        outbox.written(&turn);
    }
    outbox
}

fn left(outbox: &Outbox) -> Vec<Given> {
    outbox.take_all()
}

#[tokio::test]
async fn a_message_is_kept_until_the_far_machine_has_its_last_byte() {
    for (acknowledged, kept) in [(0, 0), (4, 0), (5, 1), (10, 2), (15, 3), (u64::MAX, 3)] {
        let outbox = outbox(&["first", "secnd", "third", "never"], 3).await;
        outbox.acknowledged().store(acknowledged, Relaxed);
        let all = ["first", "secnd", "third", "never"];
        let expected: Vec<Given> = all.iter().skip(kept).map(|message| given(message)).collect();
        assert_eq!(left(&outbox), expected, "{acknowledged} bytes acknowledged");
        assert_eq!(left(&outbox), [], "none is given back twice");
        assert_eq!(outbox.push(given("late")), Err(Refused::Ending));
    }
}

#[tokio::test]
async fn the_answer_to_a_keepalive_counts_among_the_bytes_and_is_no_message() {
    let outbox = Outbox::new(1_000);
    outbox.answer_ping();
    outbox.push(given("first")).expect("has room");
    for _ in 0..2 {
        let turn = outbox.next().await.expect("something waits");
        outbox.written(&turn);
    }
    outbox.acknowledged().store(5, Relaxed);
    outbox.rewind();
    assert_eq!(outbox.next().await, Some(Turn::Message(Bytes::from_static(b"first"))));
}

#[tokio::test]
async fn a_new_connection_is_written_what_the_last_one_may_have_lost_first_and_once() {
    let outbox = outbox(&["first", "secnd", "third"], 2).await;
    outbox.acknowledged().store(5, Relaxed);
    outbox.rewind();
    let mut written = Vec::new();
    for _ in 0..2 {
        let turn = outbox.next().await.expect("a message waits");
        outbox.written(&turn);
        written.extend_from_slice(turn.bytes());
    }
    assert_eq!(written, b"secndthird");
    outbox.acknowledged().store(10, Relaxed);
    assert_eq!(left(&outbox), [], "the count is that of the new connection");
}

#[tokio::test]
async fn the_last_word_about_each_thing_is_written_first_and_kept_for_nobody() {
    let at = |last| Outside {
        transport: sip_message::Transport::Tcp,
        address: SocketAddr::from(([198, 51, 100, last], 5060)),
    };
    let outbox = Outbox::new(8);
    outbox.push(given("message")).expect("has room");
    let word = |text: &'static str| -> Word {
        Box::new(move || Some(Bytes::from_static(text.as_bytes())))
    };
    outbox.say(About::Holding(at(1)), word("one, stale"));
    outbox.say(About::Holding(at(2)), word("two"));
    outbox.say(About::Holding(at(1)), word("one"));
    outbox.say(About::Leaving, Box::new(|| None));
    for written in ["two", "one", "message"] {
        let turn = outbox.next().await.expect("something waits");
        assert_eq!(turn.bytes(), written.as_bytes());
        outbox.written(&turn);
    }
    assert_eq!(left(&outbox), [given("message")]);
}

#[tokio::test]
async fn only_what_is_not_written_takes_up_the_room() {
    let outbox = Outbox::new(8);
    outbox.push(given("first")).expect("has room");
    assert_eq!(outbox.push(given("secnd")), Err(Refused::Full));
    let turn = outbox.next().await.expect("a message waits");
    outbox.written(&turn);
    outbox.push(given("secnd")).expect("has room again");
}
