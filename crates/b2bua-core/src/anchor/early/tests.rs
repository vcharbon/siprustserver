use std::net::SocketAddr;

use super::*;
use crate::anchor::PartyAddress;

fn anchor() -> CallAnchor {
    let at: SocketAddr = "203.0.113.1:30000".parse().unwrap();
    CallAnchor::granted(at, SocketAddr::new(at.ip(), 30002))
}

fn key(tag: &str) -> EarlyKey {
    EarlyKey::new("b-1", tag)
}

/// A description at RFC 5737 address `host`, port 5004, `sendrecv`.
fn at(host: &str) -> Statement {
    let rtp = SocketAddr::new(host.parse().unwrap(), 5004);
    let far = PartyAddress::At { rtp, rtcp: Some(SocketAddr::new(rtp.ip(), 5005)) };
    Statement { far: Some(far), direction: Direction::SendRecv, rtcp_mux: false }
}

fn said(anchor: &mut CallAnchor, tag: &str, stated: Option<Statement>, em: Option<Direction>) {
    provisional(anchor, &key(tag), Provisional { stated, early_media: em });
}

fn attached_tag(anchor: &CallAnchor) -> Option<String> {
    attached(anchor).map(|d| d.dialog.tag.clone())
}

#[test]
fn the_dialog_stated_last_is_attached() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"));
    said(&mut anchor, "a", None, None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "a provisional with nothing new");
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "a description again");
}

#[test]
fn a_dialog_with_no_description_is_never_attached() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", None, Some(Direction::SendOnly));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"));
}

/// A claim (RFC 5009 `sendrecv` or `sendonly`) is displaced only by a later
/// claim; a withdrawal (`inactive`) lets a claim stand; the attached
/// dialog's end falls back to the claiming one, else the latest.
#[test]
fn a_claim_is_displaced_only_by_a_later_claim() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), Some(Direction::SendOnly));
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "b claims nothing");
    said(&mut anchor, "b", None, Some(Direction::SendRecv));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "b claims later");
    said(&mut anchor, "a", None, Some(Direction::Inactive));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "a withdraws");
    said(&mut anchor, "a", None, Some(Direction::SendOnly));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "a claims again, later");
    ended(&mut anchor, &key("a"));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"));
}

#[test]
fn a_later_provisional_with_no_header_keeps_the_claim() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), Some(Direction::SendRecv));
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    said(&mut anchor, "a", None, None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"));
    let claim = anchor.early.iter().find(|d| d.dialog == key("a")).and_then(|d| d.early_media);
    assert_eq!(claim, Some(Direction::SendRecv));
}

#[test]
fn recvonly_and_inactive_claim_nothing() {
    for direction in [Direction::RecvOnly, Direction::Inactive] {
        let mut anchor = anchor();
        said(&mut anchor, "a", Some(at("198.51.100.20")), Some(direction));
        said(&mut anchor, "b", Some(at("198.51.100.21")), None);
        assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "{direction:?}");
    }
}

#[test]
fn the_end_of_the_attached_dialog_falls_back_to_the_claiming_one_else_the_latest() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), Some(Direction::SendRecv));
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    said(&mut anchor, "c", Some(at("198.51.100.22")), Some(Direction::SendOnly));
    ended(&mut anchor, &key("c"));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "the claiming one");
    ended(&mut anchor, &key("a"));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "else the latest");
    leg_failed(&mut anchor, "b-1");
    assert_eq!(attached(&anchor), None);
}

#[test]
fn a_hold_keeps_the_address_the_dialog_held() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    let held = Statement { far: None, direction: Direction::SendOnly, rtcp_mux: false };
    said(&mut anchor, "a", Some(held), None);
    let entry = attached(&anchor).unwrap().stated.unwrap();
    assert_eq!((entry.far, entry.direction), (at("198.51.100.20").far, Direction::SendOnly));
}

#[test]
fn the_answer_takes_its_own_description_else_the_winners_else_the_attached() {
    let mut anchor = super::tests::anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    let mut no_description = anchor.clone();
    answered(&mut no_description, &key("a"), None);
    assert_eq!(no_description.callee.far, at("198.51.100.20").far, "the winner's");
    assert!(no_description.answered && no_description.early.is_empty());
    let mut own = anchor.clone();
    answered(&mut own, &key("a"), Some(at("198.51.100.30")));
    assert_eq!(own.callee.far, at("198.51.100.30").far, "its own");
    let mut never_stated = anchor.clone();
    answered(&mut never_stated, &key("z"), None);
    assert_eq!(never_stated.callee.far, at("198.51.100.21").far, "what the relay holds");
    let mut closed = no_description.clone();
    said(&mut closed, "b", Some(at("198.51.100.21")), Some(Direction::SendRecv));
    answered(&mut closed, &key("b"), None);
    assert_eq!(closed, no_description, "a closed table takes nothing");
}

/// One early dialog past the cap drops the leg's oldest that is not
/// attached, and says so.
#[test]
fn one_dialog_past_the_cap_drops_the_oldest_not_attached() {
    let mut anchor = anchor();
    said(&mut anchor, "t0", Some(at("198.51.100.20")), Some(Direction::SendRecv));
    for n in 1..EARLY_DIALOGS_TRACKED {
        said(&mut anchor, &format!("t{n}"), Some(at("198.51.100.21")), None);
    }
    assert_eq!(anchor.early.len(), EARLY_DIALOGS_TRACKED);
    let heard = provisional(&mut anchor, &key("past"), Provisional::default());
    assert!(heard.dropped);
    let tags: Vec<&str> = anchor.early.iter().map(|d| d.dialog.tag.as_str()).collect();
    assert_eq!(tags.len(), EARLY_DIALOGS_TRACKED);
    assert!(tags.contains(&"t0"), "the attached one stays: {tags:?}");
    assert!(!tags.contains(&"t1"), "the oldest not attached goes: {tags:?}");
    let other_leg = provisional(&mut anchor, &EarlyKey::new("b-2", "x"), Provisional::default());
    assert!(!other_leg.dropped, "the cap is a leg's");
}
