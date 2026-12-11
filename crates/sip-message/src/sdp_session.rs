//! One party's session across a dialog (RFC 3264 §8): what it has stated so
//! far, a description from another author restated as the next version of
//! that session, and the way back to the author's own stream order.
//!
//! A back-to-back UA is one party on each dialog, whoever authored the
//! description it forwards. When the author changes mid-dialog, the far party
//! must still see one session: the `o=` identity it holds with the version one
//! up (§8), every m-line it was shown kept at its position (§8, §8.2), each of
//! the author's streams in the slot of the same media type where one is live.
//! What the far party then describes comes back to the author in the author's
//! own stream order, the m-lines the author never described after the
//! author's own (§8.1). Every byte a rewrite does not
//! change leaves as written, text fields that are no UTF-8 included
//! (`sdp_octets`).
//!
//! Pure and deterministic: no clocks, no randomness, no I/O.

use crate::sdp_doc::{
    media_line, parse_origin, parse_origin_value, parse_sdp_body, MediaLine, Section, Sections,
};
use crate::sdp_layout::Layout;
use crate::sdp_octets;
use std::collections::VecDeque;

use lookup_map::LookupMap;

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

/// `sdp` restated as the next description of the session `stated` names
/// (RFC 3264 §8), or `None` where it cannot be: either side has no readable
/// `o=` line, or the stated version has no next one. Whether a description is
/// restated at all is the caller's: this states how.
///
/// Session-level lines are the author's with the stated `o=` identity, the
/// version one above the stated one (every restatement is a new version, an
/// unchanged description included; §8 constrains only a version that does not
/// move). Each of the author's streams, in order, takes the first stated slot
/// not yet taken: one of its media type with a non-zero port, else one of its
/// media type, else a rejected one (§8.3.3 lets a slot change type), else a new
/// slot appended (§8.1). A stated slot left over keeps its position rejected:
/// its `m=` line with port 0, no attribute (§8.2), and the author's first
/// stream-level `c=` where the description states no session-level one
/// (RFC 4566 §5.7).
pub fn restate_session(sdp: &[u8], stated: &StatedSession) -> Option<Restated> {
    restate_next(sdp, stated, Placement::ByKind)
}

/// `sdp` restated again as the version `stated` already names: the repeat of a
/// description the far party was already given under that version (a
/// retransmitted provisional, the final repeating it), which RFC 3264 §8 keeps
/// at its version. `None` where either side has no readable `o=` line.
pub fn restate_session_again(sdp: &[u8], stated: &StatedSession) -> Option<Restated> {
    restate_held(sdp, stated, Placement::ByKind)
}

/// [`restate_session`] for a description by the author whose own stream table
/// `stated` already carries (a party mending its own `o=` sequence, a version
/// gap the stack left in it): each stream keeps its own slot (RFC 3264 §8:
/// the author's m-lines are the dialog's), and a stated slot past the
/// author's last keeps its position rejected.
pub fn restate_own_session(sdp: &[u8], stated: &StatedSession) -> Option<Restated> {
    restate_next(sdp, stated, Placement::OwnSlots)
}

/// [`restate_session_again`] placing the streams as [`restate_own_session`]
/// does.
pub fn restate_own_session_again(sdp: &[u8], stated: &StatedSession) -> Option<Restated> {
    restate_held(sdp, stated, Placement::OwnSlots)
}

/// [`restate_session`] placing the author's streams as `layout` lays them
/// (an answer laid on the offer it answers, [`crate::sdp_layout`]): no stated
/// slot is kept beyond the layout's.
pub fn restate_laid(sdp: &[u8], stated: &StatedSession, layout: &Layout) -> Option<Restated> {
    restate_next(sdp, stated, Placement::Given(layout))
}

/// [`restate_session_again`] placing the streams as [`restate_laid`] does.
pub fn restate_laid_again(sdp: &[u8], stated: &StatedSession, layout: &Layout) -> Option<Restated> {
    restate_held(sdp, stated, Placement::Given(layout))
}

/// `sdp` with its streams placed as `layout` lays them, its `o=` line and
/// every other byte as written; `None` where it has no readable `o=` line or
/// states text a rewrite cannot carry.
pub fn laid_out(sdp: &[u8], layout: &Layout) -> Option<Restated> {
    let origin = parse_origin(sdp)?;
    restate_under(sdp, &[], origin.raw_origin_line, Placement::Given(layout))
}

/// Where a restatement puts the author's streams among the stated slots.
#[derive(Clone, Copy)]
enum Placement<'a> {
    /// The first free stated slot of the stream's media type, live first.
    ByKind,
    /// The slot at the stream's own position.
    OwnSlots,
    /// The slots a layout names, a slot no stream takes rejected as the
    /// layout states it.
    Given(&'a Layout),
}

fn restate_next(sdp: &[u8], stated: &StatedSession, placement: Placement) -> Option<Restated> {
    if stated.holds_stand_in() {
        return None;
    }
    let previous = parse_origin_value(&stated.origin)?;
    restate_under(sdp, &stated.media, previous.next_version_line()?, placement)
}

fn restate_held(sdp: &[u8], stated: &StatedSession, placement: Placement) -> Option<Restated> {
    if stated.holds_stand_in() {
        return None;
    }
    parse_origin_value(&stated.origin)?;
    restate_under(sdp, &stated.media, format!("o={}", stated.origin), placement)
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
    // The stated slots by preference, each queue in stated order; a slot taken
    // through one queue is passed over by the others.
    let mut live: LookupMap<&str, VecDeque<usize>> = LookupMap::new();
    let mut of_kind: LookupMap<&str, VecDeque<usize>> = LookupMap::new();
    let mut stated_rejected: VecDeque<usize> = VecDeque::new();
    for (i, m) in stated_media.iter().enumerate() {
        of_kind.entry(m.r#type.as_str()).or_default().push_back(i);
        if m.port == Some(0) {
            stated_rejected.push_back(i);
        } else {
            live.entry(m.r#type.as_str()).or_default().push_back(i);
        }
    }
    let mut slots: Vec<Option<u32>> = vec![None; stated_media.len()];
    for (j, stream) in described.iter().enumerate() {
        let j = u32::try_from(j).ok()?;
        let kind = stream.r#type.as_str();
        let slot = first_free(live.get_mut(kind), &slots)
            .or_else(|| first_free(of_kind.get_mut(kind), &slots))
            .or_else(|| first_free(Some(&mut stated_rejected), &slots));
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
    let stub_media: Vec<MediaLine> = match placement {
        Placement::Given(layout) => layout.stubs.iter().map(|m| media_line(m)).collect(),
        Placement::ByKind | Placement::OwnSlots => stated_media.clone(),
    };
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let slots = placed(&described, &stated_media, placement)?;

    let mut out =
        with_line_end(&authored.session.replacen(&current.raw_origin_line, &next_origin, 1), eol);
    let session_c = parse_sdp_body(sdp).and_then(|d| d.c_line);
    let stub_c =
        session_c.is_none().then(|| described.iter().find_map(|m| m.c_line.clone())).flatten();
    for (i, slot) in slots.iter().enumerate() {
        match slot {
            Some(j) => {
                let section = authored.media.get(usize::try_from(*j).ok()?)?;
                out.push_str(&with_line_end(section.text, eol));
            }
            None => {
                out.push_str(&format!("m={}{eol}", rejected(stub_media.get(i)?)));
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

/// The first slot of `queue` still free, the taken ones ahead of it dropped.
fn first_free(queue: Option<&mut VecDeque<usize>>, slots: &[Option<u32>]) -> Option<usize> {
    let queue = queue?;
    let taken = queue.iter().take_while(|&&i| slots.get(i) != Some(&None)).count();
    queue.drain(..taken);
    queue.front().copied()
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

/// `sdp`, described by the far party of a dialog whose last restatement
/// carried `slots`, in the stream order of the author of that restatement, or
/// `None` where it already is: the stream in the slot carrying the author's
/// stream `j` becomes its `j`-th, and every other m-line (in a slot the author
/// never described, or past the last slot) follows in the far party's order,
/// as new streams follow the existing ones (RFC 3264 §8.1), but one at port 0
/// in a slot the author never described where `undescribed` drops it.
pub fn in_author_order(
    sdp: &[u8],
    slots: &[Option<u32>],
    undescribed: Undescribed,
) -> Option<Vec<u8>> {
    let text = sdp_octets::decode(sdp)?;
    let described = Sections::of(&text)?;
    let kept = author_order_of(sdp, &described.media, slots, undescribed);
    let unchanged =
        kept.len() == described.media.len() && kept.iter().enumerate().all(|(i, &k)| i == k);
    if unchanged {
        return None;
    }
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = with_line_end(described.session, eol);
    for &k in &kept {
        out.push_str(&with_line_end(described.media.get(k)?.text, eol));
    }
    let mut out = sdp_octets::encode(&out);
    if !text.ends_with('\n') {
        drop_line_end(&mut out);
    }
    Some(out)
}

/// For each m-line of `sdp`, its position in what [`in_author_order`] makes
/// of it under `slots` and `undescribed`, `None` for one it takes out; `None`
/// where `sdp` is no readable description.
pub fn author_order(
    sdp: &[u8],
    slots: &[Option<u32>],
    undescribed: Undescribed,
) -> Option<Vec<Option<u32>>> {
    let text = sdp_octets::decode(sdp)?;
    let described = Sections::of(&text)?;
    let kept = author_order_of(sdp, &described.media, slots, undescribed);
    let mut order = vec![None; described.media.len()];
    for (to, &from) in kept.iter().enumerate() {
        if let Some(at) = order.get_mut(from) {
            *at = Some(u32::try_from(to).ok()?);
        }
    }
    Some(order)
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

/// A stated stream's `m=` value with its port set to 0 — the stream rejected
/// (RFC 3264 §6), transport and formats as stated.
fn rejected(m: &MediaLine) -> String {
    let mut value = format!("{} 0 {}", m.r#type, m.transport);
    for f in &m.formats {
        value.push(' ');
        value.push_str(f);
    }
    value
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
        let out = restate_session(NEW_AUTHOR, &stated(HELD)).expect("another session");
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
        let out = restate_session(NEW_AUTHOR, &stated(held)).unwrap();
        assert_eq!(out.slots, vec![None, None, Some(0)]);
        assert!(text(out.sdp).ends_with(
            "t=0 0\r\nm=video 0 RTP/AVP 96\r\nm=audio 0 RTP/AVP 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n"
        ));
    }

    /// A second stream of the author's takes a rejected slot of its type,
    /// then any rejected slot (§8.3.3), then a new one (§8.1).
    #[test]
    fn further_streams_reuse_rejected_slots_then_append() {
        let held = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=image 0 udptl t38\r\n";
        let two = b"v=0\r\no=carol 900 3 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\nm=audio 30002 RTP/AVP 8\r\nm=video 30004 RTP/AVP 96\r\n";
        let out = restate_session(two, &stated(held)).unwrap();
        assert_eq!(out.slots, vec![Some(0), Some(1), Some(2)]);
        assert!(text(out.sdp).ends_with(
            "m=audio 30000 RTP/AVP 8\r\nm=audio 30002 RTP/AVP 8\r\nm=video 30004 RTP/AVP 96\r\n"
        ));
    }

    /// The author's own description keeps each stream at its own position,
    /// its rejected first stream included, where restating by media type
    /// would move its live audio into the first audio slot; at the stated
    /// version again too.
    #[test]
    fn an_authors_own_streams_keep_their_own_slots() {
        let held = b"v=0\r\no=b2b 700 7 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20002 RTP/AVP 8\r\n";
        let own = b"v=0\r\no=b2b 700 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20004 RTP/AVP 8\r\n";
        let out = restate_own_session(own, &stated(held)).unwrap();
        assert_eq!(out.slots, vec![Some(0), Some(1)]);
        assert!(text(out.sdp)
            .ends_with("o=b2b 700 8 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=audio 20004 RTP/AVP 8\r\n"));
        let again = restate_own_session_again(own, &stated(held)).unwrap();
        assert!(text(again.sdp).contains("o=b2b 700 7 IN IP4 192.0.2.10\r\n"));
        let by_kind = restate_session(own, &stated(held)).unwrap();
        assert_eq!(by_kind.slots, vec![Some(1), Some(0)], "the contrast");
    }

    /// A stated slot past the author's last stream keeps its position,
    /// rejected.
    #[test]
    fn a_stated_slot_past_the_authors_streams_stays_rejected() {
        let out = restate_own_session(NEW_AUTHOR, &stated(HELD)).unwrap();
        assert_eq!(out.slots, vec![Some(0), None]);
        assert!(text(out.sdp).ends_with("m=video 0 RTP/AVP 96\r\n"));
    }

    /// An unchanged description from the new author is still a new version.
    #[test]
    fn every_restatement_is_a_new_version() {
        let first = restate_session(NEW_AUTHOR, &stated(HELD)).unwrap();
        let again = restate_session(NEW_AUTHOR, &stated(&first.sdp)).unwrap();
        assert!(text(again.sdp).contains("o=b2b 700 9 IN IP4 192.0.2.10\r\n"));
        assert_eq!(again.slots, vec![Some(0), None]);
    }

    /// A repeat of what the far party already holds keeps the stated version.
    #[test]
    fn a_repeat_keeps_the_stated_version() {
        let first = restate_session(NEW_AUTHOR, &stated(HELD)).unwrap();
        let again = restate_session_again(NEW_AUTHOR, &stated(&first.sdp)).unwrap();
        assert_eq!(again, first, "the same bytes, the same version");
    }

    /// Nothing is restated from an unreadable origin, and a stated version with
    /// no next one is never wrapped back (RFC 3264 §8: versions only rise).
    #[test]
    fn no_restatement_without_a_next_version() {
        assert_eq!(restate_session(b"v=0\r\ns=-\r\n", &stated(HELD)), None, "no o= to restate");
        let top = StatedSession {
            origin: format!("b2b 700 {} IN IP4 192.0.2.10", u64::MAX),
            media: vec!["audio 20000 RTP/AVP 0".into()],
        };
        assert_eq!(restate_session(NEW_AUTHOR, &top), None);
    }

    #[test]
    fn a_rejected_slot_takes_a_connection_line_where_the_session_has_none() {
        let media_c = b"v=0\r\no=carol 900 3 IN IP4 198.51.100.7\r\ns=-\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\nc=IN IP4 198.51.100.7\r\n";
        let out = restate_session(media_c, &stated(HELD)).unwrap();
        assert!(text(out.sdp).ends_with("m=video 0 RTP/AVP 96\r\nc=IN IP4 198.51.100.7\r\n"));
    }

    #[test]
    fn a_bare_lf_description_keeps_its_line_ending() {
        let lf = b"v=0\no=carol 900 3 IN IP4 198.51.100.7\ns=-\nt=0 0\nm=audio 30000 RTP/AVP 8";
        let out = restate_session(lf, &stated(HELD)).unwrap();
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
        assert_eq!(restate_session(NEW_AUTHOR, &stated), None);
        assert_eq!(restate_session_again(NEW_AUTHOR, &stated), None);
        assert_eq!(under_origin(NEW_AUTHOR, &format!("{user} 7 8 IN IP4 192.0.2.10")), None);
        let in_media = StatedSession {
            origin: "b2b 700 7 IN IP4 192.0.2.10".into(),
            media: vec!["audio 20000 RTP/AVP 0".into(), "video\u{10FF0A}c=x 0 RTP/AVP 96".into()],
        };
        assert_eq!(restate_session(NEW_AUTHOR, &in_media), None);
    }

    /// The far party's description comes back to the author in the author's
    /// order; an m-line in a slot the author never described, rejected
    /// included, follows the author's (RFC 3264 §8.1).
    #[test]
    fn the_far_description_returns_in_the_author_order() {
        let answer = b"v=0\r\no=a 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=inactive\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\n";
        let follows = |slots: &[Option<u32>]| in_author_order(answer, slots, Undescribed::Follows);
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
            text(in_author_order(answer, &[None, Some(0)], Undescribed::Dropped).unwrap()),
            "v=0\r\no=a 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\na=sendrecv\r\n"
        );
    }

    /// Where each m-line goes: by its slot, then those in no slot of the
    /// author's in the far party's order, one rejected there out where
    /// dropped.
    #[test]
    fn the_author_order_names_each_m_lines_new_position() {
        let offer = b"v=0\r\no=a 1 3 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\nm=audio 4000 RTP/AVP 8\r\nm=video 5000 RTP/AVP 96\r\n";
        let follows = |slots: &[Option<u32>]| author_order(offer, slots, Undescribed::Follows);
        assert_eq!(follows(&[None, Some(0)]), Some(vec![Some(1), Some(0), Some(2)]));
        assert_eq!(follows(&[Some(1), Some(0)]), Some(vec![Some(1), Some(0), Some(2)]));
        assert_eq!(follows(&[Some(0), Some(1)]), Some(vec![Some(0), Some(1), Some(2)]));
        let dropped = author_order(offer, &[None, Some(0)], Undescribed::Dropped);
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
        let out = laid_out(NEW_AUTHOR, &layout).unwrap();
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
            text(in_author_order(offer, &[None, Some(0)], Undescribed::Dropped).unwrap()),
            "v=0\r\no=a 1 3 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8\r\nm=video 5000 RTP/AVP 96\r\n"
        );
    }
}
