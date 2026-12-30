use std::cell::Cell;

use super::super::facts::GoesTo;
use super::*;
use sip_message::Transport;

/// A line that ended after it was found takes nothing: the next one found does.
#[test]
fn a_line_that_ends_as_a_message_comes_gives_way_to_the_next_found() {
    let limits = LinkLimits::DEFAULT;
    let far = |last: u8| SocketAddr::from(([192, 0, 2, last], 5060));
    let lines = [1_u8, 2].map(|n| Arc::new(Line::new(n.into(), far(n), &limits)));
    let outside = Outside { transport: Transport::Tcp, address: far(9) };
    let end = End::new(&[outside], limits, Clock::test_at(0));
    let facts = GoesTo { outside, peer: None, of_the_link: None, handed: None };
    let message = b"OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nContent-Length: 0\r\n\r\n";
    let put = || {
        let found = Cell::new(0);
        let find = || {
            let nth = found.replace(found.get() + 1);
            Some((lines.get(nth)?.clone(), None))
        };
        end.put(find, &facts, message).map(|line| line.serial)
    };
    assert_eq!(put().expect("the first takes it"), 1);
    lines[0].outbox.finish();
    assert_eq!(put().expect("the second does"), 2);
    lines[1].outbox.finish();
    assert_eq!(put().expect_err("none is left").kind, SendErrorKind::NotConnected);
    assert_eq!(end.counters().unsent, 1);
}
