//! The set of Info Packages a party stated it is willing to receive on a
//! dialog when an INFO reached it (RFC 6086 §5.2): the `Recv-Info` of the
//! latest message it sent on that dialog that states one.
//!
//! **Where a set is stated** (RFC 6086 §7.1, Table 2): a request the party
//! sent (an INVITE, PRACK or UPDATE, its From tag the party's), or a 1xx or
//! 2xx it answered one with (its To tag the party's). A 469 states the
//! current set and changes nothing (§4.2.2), so it is not read.
//!
//! **A rejected exchange rolls back** (§5.2.4): a set stated in a request a
//! non-2xx final answered, or in a provisional to it, is void, and the
//! party's earlier set holds. A set stated in an exchange no final closed
//! when the INFO crossed may still roll back.

use sip_message::sniff;

use crate::wire::Msg;

/// The methods whose exchanges state a `Recv-Info` set (RFC 6086 §7.1).
const STATING: [&str; 3] = ["INVITE", "PRACK", "UPDATE"];

/// What a party's stated set was when a message reached it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stated {
    /// It stated no `Recv-Info` on the dialog: it supports no Info Package
    /// (§5.2.2).
    Nothing,
    /// Its latest set rides an exchange no final closed yet.
    Unsettled,
    /// Its set, and the index of the message that stated it.
    Set(usize, Vec<String>),
}

/// The set the party whose tag is `tag` stated on `call` before the message
/// at `before` in `msgs`.
pub(super) fn stated(msgs: &[Msg], call: &str, tag: &str, before: usize) -> Stated {
    for at in (0..before).rev() {
        let msg = &msgs[at];
        if msg.repeat || msg.call_id != call || !states_for(msg, tag) {
            continue;
        }
        let Some(set) = msg.head.as_deref().and_then(sniff::recv_info) else { continue };
        match closing_final(msgs, at, before) {
            None => return Stated::Unsettled,
            Some(status) if status < 300 => return Stated::Set(at, set),
            Some(_) => {}
        }
    }
    Stated::Nothing
}

/// Whether `msg` is one in which the party tagged `tag` states its set: a
/// request of a stating method it sent, or a 1xx or 2xx to one it answered.
fn states_for(msg: &Msg, tag: &str) -> bool {
    let stating = STATING.iter().any(|m| msg.cseq_method.eq_ignore_ascii_case(m));
    match msg.status() {
        None => stating && msg.from_tag.as_deref() == Some(tag),
        Some(status) => {
            stating && (101..300).contains(&status) && msg.to_tag.as_deref() == Some(tag)
        }
    }
}

/// The status of the first final, before `before`, closing the exchange of
/// the message at `at`: its own status where it is a final.
fn closing_final(msgs: &[Msg], at: usize, before: usize) -> Option<u16> {
    let msg = &msgs[at];
    if let Some(status) = msg.status().filter(|&s| s >= 200) {
        return Some(status);
    }
    msgs[at + 1..before]
        .iter()
        .filter(|m| !m.repeat && m.call_id == msg.call_id && m.cseq == msg.cseq)
        .filter(|m| m.cseq_method.eq_ignore_ascii_case(&msg.cseq_method))
        .find_map(|m| m.status().filter(|&s| s >= 200))
}
