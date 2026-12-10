//! The explanations over hand-built loss facts: Alice's lane at `A`, Bob's at
//! `B`, one dialog on the call `c`, Alice's tag `ta`, Bob's `tb`.

use super::*;
use crate::wire::Kind;

mod owed_at_taker;
mod owed_final;
mod own_request;
mod peer_charged;
mod relayed;
mod resent;

const A: &str = "127.0.0.1:5060";
const B: &str = "127.0.0.1:5070";

fn tag(end: &str) -> Option<String> {
    Some(if end == A { "ta" } else { "tb" }.to_string())
}

/// The in-dialog request `method` `cseq` on `branch`, from `src` to `dst`.
fn request(src: &str, dst: &str, method: &str, cseq: u32, branch: &str) -> Ident {
    Ident {
        src: src.to_string(),
        dst: dst.to_string(),
        kind: Kind::Request { method: method.to_string() },
        call_id: "c".to_string(),
        cseq,
        cseq_method: method.to_string(),
        branch: Some(branch.to_string()),
        from_tag: tag(src),
        to_tag: tag(dst),
        rseq: None,
    }
}

/// `src`'s `status` response to `dst`'s request `method` `cseq` on `branch`.
fn response(src: &str, dst: &str, status: u16, (method, cseq): (&str, u32), branch: &str) -> Ident {
    Ident {
        kind: Kind::Response { status },
        from_tag: tag(dst),
        to_tag: tag(src),
        ..request(src, dst, method, cseq, branch)
    }
}

/// A copy of `ident` its sender's record states, at `at`.
fn sent(ident: &Ident, fate: Fate, at: u64) -> Datagram {
    Datagram { ident: ident.clone(), marks: Marks::default(), fate, side: Side::Sender, at }
}

/// A copy of `ident` its taker's record states, at `at`.
fn taken(ident: &Ident, fate: Fate, at: u64) -> Datagram {
    Datagram { side: Side::Taker, ..sent(ident, fate, at) }
}

fn facts(datagrams: Vec<Datagram>) -> LossFacts {
    LossFacts { datagrams, ..LossFacts::default() }
}

/// `datagrams` stated as copies, and `repeated` as the copies of messages
/// sent more than once that no loss touched.
fn facts_with(datagrams: Vec<Datagram>, repeated: Vec<Datagram>) -> LossFacts {
    LossFacts { datagrams, repeated }
}

/// Endpoints match by socket where one side names no lane label, and by
/// label where both do.
#[test]
fn a_labelled_lane_is_the_socket_its_peer_reads() {
    let read = request(A, B, "INFO", 2, "z9hG4bK-n");
    let on_lane = |label: &str| Ident { src: format!("{A}#{label}"), ..read.clone() };
    let one = facts(vec![sent(&on_lane("alice"), Fate::Lost, 1)]);
    assert!(one.copies_of(&read).any_lost(), "the peer reads the labelled lane's socket");
    assert!(one.copies_of(&on_lane("alice")).any_lost());
    assert!(!one.copies_of(&on_lane("carol")).any(), "two labels on one socket are two parties");
}
