//! One party's session across a dialog (RFC 3264 §8): what it has stated so
//! far, a description from another author restated as the next version of
//! that session, and the way back to the author's own stream order.
//!
//! A back-to-back UA is one party on each dialog, whoever authored the
//! description it forwards. When the author changes mid-dialog, the far party
//! must still see one session: the `o=` identity it holds with the version one
//! up (§8), every m-line it was shown kept at its position (§8, §8.2), each of
//! the author's streams in the slot of the same media type where one is live,
//! a live stream in one of the same transport first.
//! What the far party then describes comes back to the author in the author's
//! own stream order, the m-lines the author never described after the
//! author's own (§8.1). Every byte a rewrite does not
//! change leaves as written, text fields that are no UTF-8 included
//! (`sdp_octets`).
//!
//! Pure and deterministic: no clocks, no randomness, no I/O.

use crate::sdp_bound::DescriptionBound;
use crate::sdp_connection::rejected_connection;
use crate::sdp_doc::{
    media_line, parse_origin, parse_origin_value, parse_sdp_body, MediaLine, Section, Sections,
};
use crate::sdp_layout::{first_usable, rejected_m_value, Layout, MLineIndex};
use crate::sdp_octets;
use std::collections::VecDeque;

/// What one party has stated about its session on a dialog: the value of the
/// `o=` line it last sent and the value of each of its `m=` lines, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatedSession {
    /// The `o=` line's value — everything after `o=`.
    pub origin: String,
    /// Each `m=` line's value, in document order.
    pub media: Vec<String>,
}

impl StatedSession {
    /// The session `sdp` states, or `None` where it is not a session
    /// description carrying a readable `o=` line, or states one with text a
    /// rewrite cannot carry.
    pub fn of(sdp: &[u8]) -> Option<Self> {
        let origin = parse_origin(sdp)?;
        let text = sdp_octets::decode(sdp)?;
        let media: Vec<String> =
            Sections::of(&text)?.media.iter().map(|s| s.value().to_string()).collect();
        let session = Self { origin: origin.value().to_string(), media };
        (!session.holds_stand_in()).then_some(session)
    }

    /// Whether a value states a character a rewrite cannot insert
    /// ([`sdp_octets::holds_stand_in`]).
    fn holds_stand_in(&self) -> bool {
        sdp_octets::holds_stand_in(&self.origin)
            || self.media.iter().any(|m| sdp_octets::holds_stand_in(m))
    }
}

/// A description restated under a session another author opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restated {
    /// The description as it leaves.
    pub sdp: Vec<u8>,
    /// For each of its m-lines, the position of the author's stream it
    /// carries; `None` for a stream kept rejected in place of one the author
    /// does not describe.
    pub slots: Vec<Option<u32>>,
}

/// `sdp`, by an author whose description crosses a dialog, with the `o=` line
/// `origin` gives it and its streams placed among the stated slots as
/// `placement` says, every other byte as written (RFC 3264 §8). `None` where it
/// cannot be: `sdp` or the stated session has no readable `o=` line, the
/// stated version has no next one, or a text it would insert holds a
/// character a rewrite cannot carry (`sdp_octets`). Whether a description is
/// restated at all is the caller's: this states how.
///
/// A slot no stream takes keeps its position rejected: its stated `m=` line
/// (the layout's stub under [`Placement::Given`]) with port 0, no attribute
/// (§8.2), and the address of the author's first stream-level `c=`
/// (`rejected_connection`) where the description states no session-level one
/// (RFC 8866 §5.7).
pub fn restate(sdp: &[u8], origin: OriginLine<'_>, placement: Placement<'_>) -> Option<Restated> {
    let (stated_media, origin_line) = match origin {
        OriginLine::Next(stated) => {
            let previous =
                parse_origin_value(&stated.origin).filter(|_| !stated.holds_stand_in())?;
            (stated.media.as_slice(), previous.next_version_line()?)
        }
        OriginLine::Held(stated) => {
            parse_origin_value(&stated.origin).filter(|_| !stated.holds_stand_in())?;
            (stated.media.as_slice(), format!("o={}", stated.origin))
        }
        OriginLine::AsWritten => (&[][..], parse_origin(sdp)?.raw_origin_line),
    };
    restate_under(sdp, stated_media, origin_line, placement)
}

/// The `o=` line a restatement states.
#[derive(Clone, Copy, Debug)]
pub enum OriginLine<'a> {
    /// The stated session's identity at the version one above the stated
    /// one: every restatement is a new version, an unchanged description
    /// included (RFC 3264 §8 constrains only a version that does not move).
    Next(&'a StatedSession),
    /// The stated session's `o=` line as stated: the repeat of a description
    /// the far party was already given under that version (a retransmitted
    /// provisional, the final repeating it), which §8 keeps at its version.
    Held(&'a StatedSession),
    /// The description's own `o=` line, under no stated session: no stated
    /// slot exists, so [`Placement::ByKind`] and [`Placement::OwnSlots`] keep
    /// every stream at its own position.
    AsWritten,
}

/// Where a restatement puts the author's streams among the stated slots.
#[derive(Clone, Copy, Debug)]
pub enum Placement<'a> {
    /// Each of the author's streams, in order, takes the first stated slot
    /// not yet taken: one of its media type with a non-zero port, else one of
    /// its media type, for a live stream one of its transport first in each,
    /// else a rejected one
    /// (RFC 3264 §8.3.3 lets a slot change type), else a new slot appended
    /// (§8.1), or the first slot not yet taken where the session is at the
    /// bound on a description's media sections ([`DescriptionBound`]).
    ByKind,
    /// Each stream keeps the slot at its own position, for a description by
    /// the author whose own stream table the stated session carries (a party
    /// mending its own `o=` sequence, a version gap the stack left in it:
    /// §8, the author's m-lines are the dialog's); a stated slot past the
    /// author's last keeps its position rejected.
    OwnSlots,
    /// The slots a layout names (an answer laid on the offer it answers,
    /// [`crate::sdp_layout`]), a slot no stream takes rejected as the
    /// layout's stub states it; no stated slot is kept beyond the layout's.
    Given(&'a Layout),
}

/// The stated slot each of `described`'s streams takes, `None` for a stated
/// slot none takes, in stated order, a stream past the last appended.
fn placed(
    described: &[MediaLine],
    stated_media: &[MediaLine],
    placement: Placement<'_>,
) -> Option<Vec<Option<u32>>> {
    match placement {
        Placement::OwnSlots => {
            let own = described.iter().enumerate().map(|(j, _)| u32::try_from(j).ok().map(Some));
            let past = stated_media.iter().skip(described.len()).map(|_| Some(None));
            return own.chain(past).collect();
        }
        Placement::Given(layout) => return Some(layout.slots.clone()),
        Placement::ByKind => {}
    }
    let stated = stated_media.iter().enumerate();
    let mut live = MLineIndex::of(stated.clone().filter(|(_, m)| m.port != Some(0)));
    let mut of_kind = MLineIndex::of(stated.clone());
    let mut stated_rejected: VecDeque<usize> =
        stated.filter(|(_, m)| m.port == Some(0)).map(|(i, _)| i).collect();
    let mut any: VecDeque<usize> = (0..stated_media.len()).collect();
    let mut slots: Vec<Option<u32>> = vec![None; stated_media.len()];
    for (j, stream) in described.iter().enumerate() {
        let j = u32::try_from(j).ok()?;
        let free = |i: usize| slots.get(i) == Some(&None);
        let slot = live
            .first(stream, free)
            .or_else(|| of_kind.first(stream, free))
            .or_else(|| first_usable(Some(&mut stated_rejected), free))
            .or_else(|| {
                let full = slots.len() >= DescriptionBound::DEFAULT.media;
                first_usable(full.then_some(&mut any), free)
            });
        match slot.and_then(|i| slots.get_mut(i)) {
            Some(free) => *free = Some(j),
            None => slots.push(Some(j)),
        }
    }
    Some(slots)
}

fn restate_under(
    sdp: &[u8],
    stated: &[String],
    next_origin: String,
    placement: Placement<'_>,
) -> Option<Restated> {
    if let Placement::Given(layout) = placement {
        if layout.stubs.iter().any(|m| sdp_octets::holds_stand_in(m)) {
            return None;
        }
    }
    let current = parse_origin(sdp)?;
    let text = sdp_octets::decode(sdp)?;
    let authored = Sections::of(&text)?;
    let described = parse_sdp_body(sdp).map(|d| d.media).unwrap_or_default();
    let stated_media: Vec<MediaLine> = stated.iter().map(|m| media_line(m)).collect();
    let stubs: &[String] = match placement {
        Placement::Given(layout) => &layout.stubs,
        Placement::ByKind | Placement::OwnSlots => stated,
    };
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let slots = placed(&described, &stated_media, placement)?;

    let mut out =
        with_line_end(&authored.session.replacen(&current.raw_origin_line, &next_origin, 1), eol);
    let session_c = parse_sdp_body(sdp).and_then(|d| d.c_line);
    let stub_c = session_c
        .is_none()
        .then(|| described.iter().find_map(|m| m.c_line.as_deref()))
        .flatten()
        .map(rejected_connection);
    for (i, slot) in slots.iter().enumerate() {
        match slot {
            Some(j) => {
                let section = authored.media.get(usize::try_from(*j).ok()?)?;
                out.push_str(&with_line_end(section.text, eol));
            }
            None => {
                out.push_str(&format!("m={}{eol}", rejected_m_value(stubs.get(i)?)));
                if let Some(c) = &stub_c {
                    out.push_str(&format!("c={c}{eol}"));
                }
            }
        }
    }
    let mut out = sdp_octets::encode(&out);
    if !text.ends_with('\n') && slots.last().is_some_and(Option::is_some) {
        drop_line_end(&mut out);
    }
    Some(Restated { sdp: out, slots })
}

/// `out` without the line ending it closes with, for a description that ends
/// as the one it restates did: without one.
fn drop_line_end(out: &mut Vec<u8>) {
    if out.ends_with(b"\r\n") {
        out.truncate(out.len().saturating_sub(2));
    } else if out.ends_with(b"\n") {
        out.truncate(out.len().saturating_sub(1));
    }
}

/// What [`in_author_order`] does with an m-line at port 0 in a slot the author
/// never described.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undescribed {
    /// Kept after the author's streams: a description that is no answer
    /// leaves with every m-line its writer wrote (RFC 3264 §8).
    Follows,
    /// Taken out: the description answers an offer of the author's that the
    /// stack laid out with that m-line, its own padding (RFC 3264 §6).
    Dropped,
}

/// A far party's description in its author's stream order
/// ([`in_author_order`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorOrdered {
    /// The description reordered; `None` where it already is in the author's
    /// order.
    pub sdp: Option<Vec<u8>>,
    /// For each m-line of the description as written, its position in the
    /// author's order, `None` for one taken out.
    pub order: Vec<Option<u32>>,
}

/// `sdp`, described by the far party of a dialog whose last restatement
/// carried `slots`, in the stream order of the author of that restatement,
/// with where each of its m-lines went; `None` where `sdp` is no readable
/// description. The stream in the slot carrying the author's stream `j`
/// becomes its `j`-th, and every other m-line (in a slot the author never
/// described, or past the last slot) follows in the far party's order, as new
/// streams follow the existing ones (RFC 3264 §8.1), but one at port 0 in a
/// slot the author never described where `undescribed` drops it.
pub fn in_author_order(
    sdp: &[u8],
    slots: &[Option<u32>],
    undescribed: Undescribed,
) -> Option<AuthorOrdered> {
    let text = sdp_octets::decode(sdp)?;
    let described = Sections::of(&text)?;
    let kept = author_order_of(sdp, &described.media, slots, undescribed);
    let mut order = vec![None; described.media.len()];
    for (to, &from) in kept.iter().enumerate() {
        if let Some(at) = order.get_mut(from) {
            *at = Some(u32::try_from(to).ok()?);
        }
    }
    let unchanged =
        kept.len() == described.media.len() && kept.iter().enumerate().all(|(i, &k)| i == k);
    let sdp = if unchanged { None } else { Some(reordered(&text, &described, &kept)?) };
    Some(AuthorOrdered { sdp, order })
}

/// `text`, cut into `described`, with its m-sections in the order of their
/// positions in `kept`, ending as `text` does.
fn reordered(text: &str, described: &Sections<'_>, kept: &[usize]) -> Option<Vec<u8>> {
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = with_line_end(described.session, eol);
    for &k in kept {
        out.push_str(&with_line_end(described.media.get(k)?.text, eol));
    }
    let mut out = sdp_octets::encode(&out);
    if !text.ends_with('\n') {
        drop_line_end(&mut out);
    }
    Some(out)
}

/// The positions of `media`, `sdp`'s m-sections, in the order
/// [`in_author_order`] puts them under `slots` and `undescribed`.
fn author_order_of(
    sdp: &[u8],
    media: &[Section<'_>],
    slots: &[Option<u32>],
    undescribed: Undescribed,
) -> Vec<usize> {
    let ports: Vec<Option<i64>> =
        parse_sdp_body(sdp).map(|d| d.media.iter().map(|m| m.port).collect()).unwrap_or_default();
    let dropped = |i: usize| {
        undescribed == Undescribed::Dropped && ports.get(i).copied().flatten() == Some(0)
    };
    let mut ordered: Vec<(u32, usize)> = Vec::new();
    let mut added: Vec<usize> = Vec::new();
    for i in 0..media.len() {
        match slots.get(i).copied().flatten() {
            Some(j) => ordered.push((j, i)),
            None if dropped(i) => {}
            None => added.push(i),
        }
    }
    ordered.sort_by_key(|(j, _)| *j);
    ordered.into_iter().map(|(_, i)| i).chain(added).collect()
}

/// `sdp` stated under `origin`, an `o=` value (the next version of a session
/// its author already stated on the dialog, RFC 3264 §8), every other byte as
/// written. `None` where `sdp` has no readable `o=` line.
pub fn under_origin(sdp: &[u8], origin: &str) -> Option<Vec<u8>> {
    if sdp_octets::holds_stand_in(origin) {
        return None;
    }
    let current = parse_origin(sdp)?;
    let text = sdp_octets::decode(sdp)?;
    Some(sdp_octets::encode(&text.replacen(&current.raw_origin_line, &format!("o={origin}"), 1)))
}

/// The `o=` value of a session this stack owns (RFC 4566 §5.2): `username`,
/// `session_id`, `version`, `IN`, and `address` under its address type,
/// `IP6` for an IPv6 literal and `IP4` for anything else (an IPv4 literal or a
/// domain name).
pub fn owned_origin(username: &str, session_id: u64, version: u64, address: &str) -> String {
    let addrtype = match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(_)) => "IP6",
        _ => "IP4",
    };
    format!("{username} {session_id} {version} IN {addrtype} {address}")
}

/// `sdp` as the first description of a session this stack opens at `stamp`:
/// its `o=` sess-id and sess-version both `stamp` (RFC 4566 §5.2 suggests a
/// timestamp for both), every other byte as written. `None` where `sdp` has
/// no readable `o=` line.
pub fn stamp_session(sdp: &[u8], stamp: u64) -> Option<Vec<u8>> {
    let origin = parse_origin(sdp)?;
    let stamped = format!(
        "o={} {stamp} {stamp} {} {} {}",
        origin.username, origin.nettype, origin.addrtype, origin.unicast_address
    );
    let text = sdp_octets::decode(sdp)?;
    Some(sdp_octets::encode(&text.replacen(&origin.raw_origin_line, &stamped, 1)))
}

/// `piece` ending with `eol` — a last line written without one gets it.
fn with_line_end(piece: &str, eol: &str) -> String {
    let mut s = piece.to_string();
    if !s.is_empty() && !s.ends_with('\n') {
        s.push_str(eol);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELD: &[u8] = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\nm=video 20002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
    const NEW_AUTHOR: &[u8] = b"v=0\r\no=carol 900 3 IN IP4 198.51.100.7\r\ns=carol\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

    fn stated(sdp: &[u8]) -> StatedSession {
        StatedSession::of(sdp).expect("a stated session")
    }

    fn text(b: Vec<u8>) -> String {
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn a_stated_session_keeps_the_origin_and_each_m_line() {
        let s = stated(HELD);
        assert_eq!(s.origin, "b2b 700 7 IN IP4 192.0.2.10");
        assert_eq!(s.media, vec!["audio 20000 RTP/AVP 0", "video 20002 RTP/AVP 96"]);
        assert!(StatedSession::of(b"v=0\r\ns=-\r\n").is_none(), "no o= line");
        assert!(StatedSession::of(b"").is_none());
    }

    /// RFC 3264 §8: the identity stays, the version rises by one, the
    /// session-level lines are the new author's; the video stream the author
    /// does not describe keeps its position, rejected (§8.2).
    #[test]
    fn a_new_author_is_restated_under_the_held_session() {
        let out = restate(NEW_AUTHOR, OriginLine::Next(&stated(HELD)), Placement::ByKind)
            .expect("another session");
        assert_eq!(
            text(out.sdp),
            "v=0\r\no=b2b 700 8 IN IP4 192.0.2.10\r\ns=carol\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\n"
        );
        assert_eq!(out.slots, vec![Some(0), None]);
    }

    /// The author's audio goes to the dialog's live audio slot, wherever it
    /// sits; the slot before it stays where it is, rejected.
    #[test]
    fn a_stream_takes_the_live_slot_of_its_media_type() {
        let held = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=video 20002 RTP/AVP 96\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20000 RTP/AVP 0\r\n";
        let out = restate(NEW_AUTHOR, OriginLine::Next(&stated(held)), Placement::ByKind).unwrap();
        assert_eq!(out.slots, vec![None, None, Some(0)]);
        assert!(text(out.sdp).ends_with(
            "t=0 0\r\nm=video 0 RTP/AVP 96\r\nm=audio 0 RTP/AVP 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"
        ));
    }

    /// Transport only breaks ties: a live slot of the stream's media type is
    /// taken over a rejected one of its transport.
    #[test]
    fn a_live_slot_of_another_transport_comes_before_a_rejected_one_of_its_own() {
        let held = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 8\r\nm=audio 20000 RTP/SAVP 8\r\n";
        let out = restate(NEW_AUTHOR, OriginLine::Next(&stated(held)), Placement::ByKind).unwrap();
        assert_eq!(out.slots, vec![None, Some(0)]);
    }

    /// A second stream of the author's takes a rejected slot of its type,
    /// then any rejected slot (§8.3.3), then a new one (§8.1).
    #[test]
    fn further_streams_reuse_rejected_slots_then_append() {
        let held = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=image 0 udptl t38\r\n";
        let two = b"v=0\r\no=carol 900 3 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\nm=audio 30002 RTP/AVP 8\r\nm=video 30004 RTP/AVP 96\r\n";
        let out = restate(two, OriginLine::Next(&stated(held)), Placement::ByKind).unwrap();
        assert_eq!(out.slots, vec![Some(0), Some(1), Some(2)]);
        assert!(text(out.sdp).ends_with(
            "m=audio 30000 RTP/AVP 8\r\nm=audio 30002 RTP/AVP 8\r\nm=video 30004 RTP/AVP 96\r\n"
        ));
    }

    /// Slots are appended up to the bound on a description's media sections;
    /// past it a stream takes the first slot left of another media type
    /// (§8.3.3), so no description leaves with more than its reader takes.
    #[test]
    fn a_session_at_the_bound_on_media_sections_grows_no_slot() {
        let of = |kind: &str, n: usize| {
            let head = "v=0\r\no=carol 900 3 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n";
            head.to_string() + &format!("m={kind} 30000 RTP/AVP 0\r\n").repeat(n)
        };
        let max = crate::DescriptionBound::DEFAULT.media;
        let held = stated(of("audio", max - 1).as_bytes());
        let two = of("video", 2);
        let out = restate(two.as_bytes(), OriginLine::Next(&held), Placement::ByKind).unwrap();
        let mut slots = vec![None; max];
        slots[max - 1] = Some(0);
        slots[0] = Some(1);
        assert_eq!(out.slots, slots);
        assert_eq!(crate::DescriptionBound::DEFAULT.past(&out.sdp), None);
    }

    /// The author's own description keeps each stream at its own position,
    /// its rejected first stream included, where restating by media type
    /// would move its live audio into the first audio slot; at the stated
    /// version again too.
    #[test]
    fn an_authors_own_streams_keep_their_own_slots() {
        let held = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20002 RTP/AVP 8\r\n";
        let own = b"v=0\r\no=b2b 700 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20004 RTP/AVP 8\r\n";
        let out = restate(own, OriginLine::Next(&stated(held)), Placement::OwnSlots).unwrap();
        assert_eq!(out.slots, vec![Some(0), Some(1)]);
        assert!(text(out.sdp)
            .ends_with("o=b2b 700 8 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20004 RTP/AVP 8\r\n"));
        let again = restate(own, OriginLine::Held(&stated(held)), Placement::OwnSlots).unwrap();
        assert!(text(again.sdp).contains("o=b2b 700 7 IN IP4 192.0.2.10\r\n"));
        let by_kind = restate(own, OriginLine::Next(&stated(held)), Placement::ByKind).unwrap();
        assert_eq!(by_kind.slots, vec![Some(1), Some(0)], "the contrast");
    }

    /// A stated slot past the author's last stream keeps its position,
    /// rejected.
    #[test]
    fn a_stated_slot_past_the_authors_streams_stays_rejected() {
        let out =
            restate(NEW_AUTHOR, OriginLine::Next(&stated(HELD)), Placement::OwnSlots).unwrap();
        assert_eq!(out.slots, vec![Some(0), None]);
        assert!(text(out.sdp).ends_with("m=video 0 RTP/AVP 96\r\n"));
    }

    /// An unchanged description from the new author is still a new version.
    #[test]
    fn every_restatement_is_a_new_version() {
        let first =
            restate(NEW_AUTHOR, OriginLine::Next(&stated(HELD)), Placement::ByKind).unwrap();
        let again =
            restate(NEW_AUTHOR, OriginLine::Next(&stated(&first.sdp)), Placement::ByKind).unwrap();
        assert!(text(again.sdp).contains("o=b2b 700 9 IN IP4 192.0.2.10\r\n"));
        assert_eq!(again.slots, vec![Some(0), None]);
    }

    /// A repeat of what the far party already holds keeps the stated version.
    #[test]
    fn a_repeat_keeps_the_stated_version() {
        let first =
            restate(NEW_AUTHOR, OriginLine::Next(&stated(HELD)), Placement::ByKind).unwrap();
        let again =
            restate(NEW_AUTHOR, OriginLine::Held(&stated(&first.sdp)), Placement::ByKind).unwrap();
        assert_eq!(again, first, "the same bytes, the same version");
    }

    /// Nothing is restated from an unreadable origin, and a stated version with
    /// no next one is never wrapped back (RFC 3264 §8: versions only rise).
    #[test]
    fn no_restatement_without_a_next_version() {
        assert_eq!(
            restate(b"v=0\r\ns=-\r\n", OriginLine::Next(&stated(HELD)), Placement::ByKind),
            None,
            "no o= to restate"
        );
        let top = StatedSession {
            origin: format!("b2b 700 {} IN IP4 192.0.2.10", u64::MAX),
            media: vec!["audio 20000 RTP/AVP 0".into()],
        };
        assert_eq!(restate(NEW_AUTHOR, OriginLine::Next(&top), Placement::ByKind), None);
    }

    #[test]
    fn a_rejected_slot_takes_a_connection_line_where_the_session_has_none() {
        let media_c = b"v=0\r\no=carol 900 3 IN IP4 198.51.100.7\r\ns=-\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\nc=IN IP4 198.51.100.7\r\n";
        let out = restate(media_c, OriginLine::Next(&stated(HELD)), Placement::ByKind).unwrap();
        assert!(text(out.sdp).ends_with("m=video 0 RTP/AVP 96\r\nc=IN IP4 198.51.100.7\r\n"));
    }

    #[test]
    fn a_bare_lf_description_keeps_its_line_ending() {
        let lf = b"v=0\no=carol 900 3 IN IP4 198.51.100.7\ns=-\nt=0 0\nm=audio 30000 RTP/AVP 8";
        let out = restate(lf, OriginLine::Next(&stated(HELD)), Placement::ByKind).unwrap();
        assert_eq!(
            text(out.sdp),
            "v=0\no=b2b 700 8 IN IP4 192.0.2.10\ns=-\nt=0 0\nm=audio 30000 RTP/AVP 8\nm=video 0 RTP/AVP 96\n"
        );
    }

    /// The sess-id and sess-version both take the stamp; username, network
    /// type, address and every other line are as written.
    #[test]
    fn a_stamped_session_takes_the_stamp_as_id_and_version() {
        let template = b"v=0\r\no=b2b 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 6000 RTP/AVP 8\r\na=ptime:20\r\n";
        assert_eq!(
            text(stamp_session(template, 1_700_000_000_123).expect("a stamped session")),
            "v=0\r\no=b2b 1700000000123 1700000000123 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 6000 RTP/AVP 8\r\na=ptime:20\r\n"
        );
        let lf = b"v=0\no=- 0 0 IN IP4 192.0.2.10\ns=-\nt=0 0";
        assert_eq!(
            text(stamp_session(lf, 7).unwrap()),
            "v=0\no=- 7 7 IN IP4 192.0.2.10\ns=-\nt=0 0"
        );
        assert_eq!(stamp_session(b"v=0\r\ns=-\r\n", 7), None, "no o= to stamp");
    }

    /// An owned origin states its address type by the address it names.
    #[test]
    fn an_owned_origin_states_the_address_type_of_its_address() {
        assert_eq!(owned_origin("-", 42, 7, "203.0.113.1"), "- 42 7 IN IP4 203.0.113.1");
        assert_eq!(owned_origin("sbc", 42, 8, "2001:db8::1"), "sbc 42 8 IN IP6 2001:db8::1");
        assert_eq!(owned_origin("-", 1, 1, "sbc.example.com"), "- 1 1 IN IP4 sbc.example.com");
    }

    /// Text a rewrite inserts holding a character that stands for a byte in
    /// a description's own text (`sdp_octets`) is no text it can write: the
    /// description is left as written, and no line break of the stated text
    /// reaches the wire.
    #[test]
    fn inserted_text_holding_a_stand_in_writes_nothing() {
        let user =
            "x\u{10FF0D}\u{10FF0A}c=IN\u{10FF20}IP4\u{10FF20}203.0.113.66\u{10FF0D}\u{10FF0A}a=y";
        let stated = StatedSession {
            origin: format!("{user} 7 7 IN IP4 192.0.2.10"),
            media: vec!["audio 20000 RTP/AVP 8".into()],
        };
        assert_eq!(restate(NEW_AUTHOR, OriginLine::Next(&stated), Placement::ByKind), None);
        assert_eq!(restate(NEW_AUTHOR, OriginLine::Held(&stated), Placement::ByKind), None);
        assert_eq!(under_origin(NEW_AUTHOR, &format!("{user} 7 8 IN IP4 192.0.2.10")), None);
        let in_media = StatedSession {
            origin: "b2b 700 7 IN IP4 192.0.2.10".into(),
            media: vec!["audio 20000 RTP/AVP 0".into(), "video\u{10FF0A}c=x 0 RTP/AVP 96".into()],
        };
        assert_eq!(restate(NEW_AUTHOR, OriginLine::Next(&in_media), Placement::ByKind), None);
    }

    /// The far party's description comes back to the author in the author's
    /// order; an m-line in a slot the author never described, rejected
    /// included, follows the author's (RFC 3264 §8.1).
    #[test]
    fn the_far_description_returns_in_the_author_order() {
        let answer = b"v=0\r\no=a 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=inactive\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\n";
        let follows = |slots: &[Option<u32>]| {
            in_author_order(answer, slots, Undescribed::Follows).and_then(|o| o.sdp)
        };
        assert_eq!(
            text(follows(&[None, Some(0)]).unwrap()),
            "v=0\r\no=a 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\na=inactive\r\n"
        );
        assert!(text(follows(&[Some(1), Some(0)]).unwrap()).ends_with(
            "t=0 0\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\nm=video 0 RTP/AVP 96\r\na=inactive\r\n"
        ));
        assert_eq!(follows(&[Some(0), Some(1)]), None, "already in order");
    }

    /// An answer to an offer the stack laid out comes back without the
    /// m-line rejected in the slot the author never described: the stack's
    /// padding of that offer (RFC 3264 §6).
    #[test]
    fn an_answer_returns_without_the_padding_of_its_offer() {
        let answer = b"v=0\r\no=a 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\n";
        assert_eq!(
            text(in_author_order(answer, &[None, Some(0)], Undescribed::Dropped).unwrap().sdp.unwrap()),
            "v=0\r\no=a 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\n"
        );
    }

    /// Where each m-line goes: by its slot, then those in no slot of the
    /// author's in the far party's order, one rejected there out where
    /// dropped.
    #[test]
    fn the_author_order_names_each_m_lines_new_position() {
        let offer = b"v=0\r\no=a 1 3 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\nm=audio 4000 RTP/AVP 8\r\nm=video 5000 RTP/AVP 96\r\n";
        let order = |slots: &[Option<u32>], undescribed| {
            in_author_order(offer, slots, undescribed).map(|o| o.order)
        };
        let follows = |slots: &[Option<u32>]| order(slots, Undescribed::Follows);
        assert_eq!(follows(&[None, Some(0)]), Some(vec![Some(1), Some(0), Some(2)]));
        assert_eq!(follows(&[Some(1), Some(0)]), Some(vec![Some(1), Some(0), Some(2)]));
        assert_eq!(follows(&[Some(0), Some(1)]), Some(vec![Some(0), Some(1), Some(2)]));
        let dropped = order(&[None, Some(0)], Undescribed::Dropped);
        assert_eq!(dropped, Some(vec![None, Some(0), Some(1)]));
    }

    /// A layout keeps the `o=` line and places the streams it names, an
    /// m-line it leaves empty rejected as its stub states it.
    #[test]
    fn a_laid_out_description_keeps_its_origin() {
        let layout = Layout {
            slots: vec![Some(0), None],
            stubs: vec!["audio 1 RTP/AVP 0".into(), "video 2 RTP/AVP 96 97".into()],
        };
        let out = restate(NEW_AUTHOR, OriginLine::AsWritten, Placement::Given(&layout)).unwrap();
        assert_eq!(
            text(out.sdp),
            format!("{}m=video 0 RTP/AVP 96 97\r\n", text(NEW_AUTHOR.to_vec()))
        );
        assert_eq!(out.slots, layout.slots);
    }

    /// A stream the far party brings live in a slot the author never
    /// described, or past the last slot, is a stream it adds: kept, after the
    /// author's.
    #[test]
    fn a_stream_the_far_party_adds_follows_the_authors() {
        let offer = b"v=0\r\no=a 1 3 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 5000 RTP/AVP 96\r\nm=audio 4000 RTP/AVP 8\r\n";
        assert_eq!(
            text(in_author_order(offer, &[None, Some(0)], Undescribed::Dropped).unwrap().sdp.unwrap()),
            "v=0\r\no=a 1 3 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\nm=video 5000 RTP/AVP 96\r\n"
        );
    }
}
