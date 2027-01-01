//! Which addresses of a call's messages are the system under test's: the one
//! the run states, and those the system opens a called leg from.

use std::collections::BTreeSet;

use sip_message::sniff;

use super::message::Message;

/// The addresses of the system in `sorted`, one call's messages in time
/// order: `stated`, the one the run names, and each other that sends an
/// INVITE outside a dialog, takes none and exchanges nothing with `stated`.
/// None is added where `stated` took no such INVITE, nor an address one of
/// whose receivers sends its own first one after: that receiver is a hop,
/// and the sender may be one or the caller.
pub(super) fn addresses<'a>(sorted: &[&'a Message], stated: &'a str) -> BTreeSet<&'a str> {
    let openings: Vec<(&str, &str)> = sorted
        .iter()
        .filter(|m| opens_a_dialog(m))
        .map(|m| (m.src.as_str(), m.dst.as_str()))
        .collect();
    let takes = |addr: &str| openings.iter().any(|(_, dst)| *dst == addr);
    let first_sent = |addr: &str| openings.iter().position(|(src, _)| *src == addr);
    let hop_opening = |addr: &str| {
        openings
            .iter()
            .enumerate()
            .filter(|(_, (src, _))| *src == addr)
            .any(|(taken, (_, dst))| first_sent(dst).is_some_and(|sent| sent > taken))
    };
    let meets_stated = |addr: &str| {
        sorted
            .iter()
            .any(|m| (m.src == addr && m.dst == stated) || (m.src == stated && m.dst == addr))
    };
    let called_from = openings
        .iter()
        .map(|(src, _)| *src)
        .filter(|src| takes(stated) && !takes(src) && !meets_stated(src) && !hop_opening(src));
    called_from.chain([stated]).collect()
}

/// Whether `m` is an INVITE outside any dialog (RFC 3261 §12.2.1.1).
fn opens_a_dialog(m: &Message) -> bool {
    m.method.as_deref() == Some("INVITE") && m.bytes().is_ok_and(|b| sniff::to_tag(&b).is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::out::Datagram;

    /// The last of two hops behind the system sends the called party its
    /// INVITE, and is no address of the system: it took one.
    #[test]
    fn a_hop_that_took_the_invite_is_not_the_system() {
        let (alice, sut, bob) = ("192.0.2.1:5060", "192.0.2.5:5060", "192.0.2.9:5060");
        let (near, far) = ("192.0.2.21:5060", "192.0.2.22:5060");
        let path = [(alice, sut), (sut, near), (near, far), (far, bob)];
        let messages = path.map(|(src, dst)| {
            let d = Datagram {
                t_ms: 0,
                leg: "leg".into(),
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                fault: None,
                raw: b"INVITE sip:bob@192.0.2.9 SIP/2.0\r\nTo: <sip:bob@192.0.2.9>\r\n\r\n"
                    .to_vec(),
            };
            Message::of(None, "c1", &d)
        });
        let sorted: Vec<&Message> = messages.iter().collect();
        assert_eq!(addresses(&sorted, sut), BTreeSet::from([sut]));
    }
}
