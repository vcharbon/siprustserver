//! Where a description's streams go among the m-lines a dialog's peer holds
//! (RFC 3264 §6, §8): an answer takes exactly the m-lines of the offer it
//! answers, position by position, and any other description keeps every
//! m-line the peer holds, a stream it no longer describes at port 0.
//!
//! A layout names, for each m-line the description leaves with, the stream of
//! the description it carries, or none: that m-line then leaves rejected
//! (port 0) as the layout states it, its media type, transport and formats
//! those of the m-line the peer holds there (`rejected_m_value`, the one
//! writer of a rejected m-line). A stream a layout places nowhere does not
//! leave. Among the m-lines a live stream may take by media type, it takes
//! one of its own transport first (`MLineIndex`): an answered stream keeps
//! the transport of the stream it answers (§6). Transport only breaks ties:
//! it never overrides the order or live rules of a layout, and a stream at
//! port 0 carries no media and has no preference.
//!
//! Streams grouped under BUNDLE (RFC 8843) are out of scope: an m-line is
//! known by its `m=` value alone, no `mid` is recorded, so a stream left out
//! keeps its `mid` in the author's `group` line and a rejected m-line the
//! layout adds carries none. The shared transport and its demultiplexing are
//! the parties' own.
//!
//! Pure and deterministic: no clocks, no randomness, no I/O.

use crate::sdp_doc::{media_line, parse_sdp_body, port_field, MediaLine};
use lookup_map::LookupMap;
use std::collections::VecDeque;

/// A description's streams laid on the m-lines a peer holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// For each m-line, the position of the description's stream it carries;
    /// `None` for one that leaves rejected.
    pub slots: Vec<Option<u32>>,
    /// For each m-line, the `m=` value it leaves rejected from (port set to
    /// 0), read where its slot is `None`.
    pub stubs: Vec<String>,
}

/// `answer` laid on the offer whose m-lines are `offer_media` (RFC 3264 §6):
/// one m-line per offered one. With `order`, the offer's m-line `i` carries
/// the answer's stream `order[i]`, the offer having reached the answerer
/// with its streams so placed; without, each of the answer's streams takes
/// the first free offered m-line of its media type, a live stream only one
/// offered live and one of its transport first. An offered m-line no stream
/// takes leaves rejected.
pub fn answer_layout(
    answer: &[u8],
    offer_media: &[String],
    order: Option<&[Option<u32>]>,
) -> Layout {
    let streams = parse_sdp_body(answer).map(|d| d.media).unwrap_or_default();
    let slots: Vec<Option<u32>> = match order {
        Some(order) => (0..offer_media.len())
            .map(|i| order.get(i).copied().flatten().filter(|&j| usize_of(j) < streams.len()))
            .collect(),
        None => by_media_type(&streams, offer_media),
    };
    Layout { slots, stubs: offer_media.to_vec() }
}

/// `sdp` laid on the m-lines `held` the peer holds (RFC 3264 §8): each stream,
/// in order, in the next held m-line of its media type (`in_held_order`), a
/// held m-line no stream takes leaving rejected; where its streams do not so
/// fit, each at its own position, an m-line past its last one leaving
/// rejected. `None` where `sdp` describes at least as many streams.
pub fn held_layout(sdp: &[u8], held: &[String]) -> Option<Layout> {
    let streams = parse_sdp_body(sdp).map(|d| d.media).unwrap_or_default();
    if streams.len() >= held.len() {
        return None;
    }
    let slots = in_held_order(&streams, held).unwrap_or_else(|| {
        (0..held.len())
            .map(|j| (j < streams.len()).then(|| u32::try_from(j).ok()).flatten())
            .collect()
    });
    Some(Layout { slots, stubs: held.to_vec() })
}

/// Each stream of `streams`, in order, in the next m-line of `held` of its
/// media type and transport, else of its media type; where they do not so
/// fit, each in the next of its media type alone; `None` where one finds
/// none.
fn in_held_order(streams: &[MediaLine], held: &[String]) -> Option<Vec<Option<u32>>> {
    let held: Vec<MediaLine> = held.iter().map(|m| media_line(m)).collect();
    in_order(streams, &held, |index, stream, next| index.first(stream, |i| i >= next)).or_else(
        || {
            in_order(streams, &held, |index, stream, next| {
                index.first_of_type(stream, |i| i >= next)
            })
        },
    )
}

/// Each stream of `streams`, in order, in the m-line of `held` that `pick`
/// takes for it, given the first position it may take (one past the last
/// placed); `None` where `pick` takes none.
fn in_order(
    streams: &[MediaLine],
    held: &[MediaLine],
    pick: impl Fn(&mut MLineIndex<'_>, &MediaLine, usize) -> Option<usize>,
) -> Option<Vec<Option<u32>>> {
    let mut index = MLineIndex::of(held.iter().enumerate());
    let mut slots: Vec<Option<u32>> = vec![None; held.len()];
    let mut next = 0;
    for (j, stream) in streams.iter().enumerate() {
        let i = pick(&mut index, stream, next)?;
        *slots.get_mut(i)? = Some(u32::try_from(j).ok()?);
        next = i + 1;
    }
    Some(slots)
}

impl Layout {
    /// Whether the layout leaves a description of `count` streams as it is:
    /// each stream at its own position, no other m-line.
    pub fn keeps(&self, count: usize) -> bool {
        self.slots.len() == count
            && self.slots.iter().enumerate().all(|(i, s)| s.map(usize_of) == Some(i))
    }
}

fn usize_of(j: u32) -> usize {
    usize::try_from(j).unwrap_or(usize::MAX)
}

/// Each stream of `streams`, in order, in the first offered m-line of its
/// media type no earlier stream took: for a live stream one offered live,
/// one of its transport first; for a rejected one any.
fn by_media_type(streams: &[MediaLine], offer_media: &[String]) -> Vec<Option<u32>> {
    let offered: Vec<MediaLine> = offer_media.iter().map(|m| media_line(m)).collect();
    let mut offered_live =
        MLineIndex::of(offered.iter().enumerate().filter(|(_, m)| m.port != Some(0)));
    let mut any_offered = MLineIndex::of(offered.iter().enumerate());
    let mut slots: Vec<Option<u32>> = vec![None; offered.len()];
    for (j, stream) in streams.iter().enumerate() {
        let free = |i: usize| slots.get(i) == Some(&None);
        let index = if stream.port == Some(0) { &mut any_offered } else { &mut offered_live };
        if let (Some(i), Ok(j)) = (index.first(stream, free), u32::try_from(j)) {
            if let Some(slot) = slots.get_mut(i) {
                *slot = Some(j);
            }
        }
    }
    slots
}

/// m-lines indexed by media type and transport, and by media type, each in
/// m-line order, for the streams that take them (RFC 3264 §6: an answered
/// stream keeps the transport of the stream it answers). A caller's test of
/// an m-line only ever turns from usable to not: an m-line it refuses once
/// is never offered again.
pub(crate) struct MLineIndex<'a> {
    of_transport: LookupMap<&'a str, LookupMap<&'a str, VecDeque<usize>>>,
    of_type: LookupMap<&'a str, VecDeque<usize>>,
}

impl<'a> MLineIndex<'a> {
    /// The m-lines `lines` names, each with its position.
    pub(crate) fn of(lines: impl IntoIterator<Item = (usize, &'a MediaLine)>) -> Self {
        let mut index = Self { of_transport: LookupMap::new(), of_type: LookupMap::new() };
        for (i, m) in lines {
            let kind = m.r#type.as_str();
            let by_transport = index.of_transport.entry(kind).or_default();
            by_transport.entry(m.transport.as_str()).or_default().push_back(i);
            index.of_type.entry(kind).or_default().push_back(i);
        }
        index
    }

    /// The first m-line `usable` takes of `stream`'s media type and
    /// transport, else the first of its media type; a stream at port 0
    /// carries no media and takes the first of its media type. `None` where
    /// `usable` takes none of that type.
    pub(crate) fn first(
        &mut self,
        stream: &MediaLine,
        usable: impl Fn(usize) -> bool + Copy,
    ) -> Option<usize> {
        if stream.port == Some(0) {
            return self.first_of_type(stream, usable);
        }
        let of_transport = self
            .of_transport
            .get_mut(stream.r#type.as_str())
            .and_then(|by_transport| by_transport.get_mut(stream.transport.as_str()));
        first_usable(of_transport, usable).or_else(|| self.first_of_type(stream, usable))
    }

    /// The first m-line `usable` takes of `stream`'s media type, whatever
    /// its transport.
    fn first_of_type(
        &mut self,
        stream: &MediaLine,
        usable: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        first_usable(self.of_type.get_mut(stream.r#type.as_str()), usable)
    }
}

/// The first position of `queue` that `usable` takes, the refused ones ahead
/// of it dropped.
pub(crate) fn first_usable(
    queue: Option<&mut VecDeque<usize>>,
    usable: impl Fn(usize) -> bool,
) -> Option<usize> {
    let queue = queue?;
    let refused = queue.iter().take_while(|&&i| !usable(i)).count();
    queue.drain(..refused);
    queue.front().copied()
}

/// The `m=` value of a stream rejected (RFC 3264 §6), the one writer of a
/// rejected m-line's value: `m_value` with its port field set to 0 (a
/// `/<number of ports>` dropped), every other token as written, one space
/// apart; a value whose port already is 0 as written. What follows the
/// m-line (a direction, a `mid`, a `c=` line) is the caller's to state.
pub(crate) fn rejected_m_value(m_value: &str) -> String {
    let mut tokens = crate::whitespace::split(m_value);
    let kind = tokens.next().unwrap_or_default();
    if tokens.next().and_then(port_field).is_some_and(|(port, _)| port == 0) {
        return m_value.to_string();
    }
    let rest: Vec<&str> = tokens.collect();
    if rest.is_empty() {
        format!("{kind} 0")
    } else {
        format!("{kind} 0 {}", rest.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn media(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn sdp(m: &str) -> Vec<u8> {
        format!("v=0\r\no=b 1 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\n{m}")
            .into_bytes()
    }

    #[test]
    fn an_answer_laid_by_the_offers_order_takes_its_count() {
        let offer = media(&["audio 1000 RTP/AVP 0", "video 0 RTP/AVP 96", "video 1002 RTP/AVP 96"]);
        let answer = sdp("m=audio 2000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n");
        let laid = answer_layout(&answer, &offer, Some(&[Some(0), None, Some(1)]));
        assert_eq!(laid.slots, vec![Some(0), None, Some(1)]);
        assert_eq!(laid.stubs, offer);
        assert!(!laid.keeps(2));
    }

    #[test]
    fn an_answer_stream_past_the_offer_is_dropped_and_a_missing_one_rejected() {
        let offer = media(&["audio 1000 RTP/AVP 0"]);
        let more = sdp("m=audio 2000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n");
        let laid = answer_layout(&more, &offer, Some(&[Some(0)]));
        assert_eq!(laid.slots, vec![Some(0)]);
        assert!(!laid.keeps(2), "the extra stream goes");
        let offer = media(&["audio 1000 RTP/AVP 0", "video 1002 RTP/AVP 96"]);
        let fewer = sdp("m=audio 2000 RTP/AVP 0\r\n");
        let laid = answer_layout(&fewer, &offer, Some(&[Some(0), Some(1)]));
        assert_eq!(laid.slots, vec![Some(0), None]);
    }

    #[test]
    fn an_answer_already_in_the_offers_layout_keeps_its_streams() {
        let offer = media(&["audio 1000 RTP/AVP 0", "video 1002 RTP/AVP 96"]);
        let answer = sdp("m=audio 2000 RTP/AVP 0\r\nm=video 2002 RTP/AVP 96\r\n");
        assert!(answer_layout(&answer, &offer, Some(&[Some(0), Some(1)])).keeps(2));
        assert!(answer_layout(&answer, &offer, None).keeps(2));
    }

    /// An answer made to another offer than the peer's: each stream by its
    /// media type, never live into an m-line offered at port 0.
    #[test]
    fn an_answer_to_another_offer_is_laid_by_media_type() {
        let offer = media(&["audio 0 RTP/AVP 0", "video 1002 RTP/AVP 96", "audio 1004 RTP/AVP 0"]);
        let answer = sdp("m=audio 2000 RTP/AVP 0\r\n");
        let laid = answer_layout(&answer, &offer, None);
        assert_eq!(laid.slots, vec![None, None, Some(0)]);
    }

    #[test]
    fn a_description_shorter_than_what_is_held_keeps_the_held_m_lines() {
        let held = media(&["audio 1000 RTP/AVP 0", "video 1002 RTP/AVP 96"]);
        let laid = held_layout(&sdp("m=audio 2000 RTP/AVP 0\r\n"), &held).unwrap();
        assert_eq!(laid, Layout { slots: vec![Some(0), None], stubs: held.clone() });
        let as_long = sdp("m=audio 2000 RTP/AVP 0\r\nm=audio 2002 RTP/AVP 0\r\n");
        assert_eq!(held_layout(&as_long, &held), None);
    }

    #[test]
    fn a_stream_dropped_mid_list_is_kept_rejected_at_its_position() {
        let held =
            media(&["audio 1000 RTP/AVP 0", "video 1002 RTP/AVP 96", "audio 1004 RTP/AVP 0"]);
        let laid = held_layout(&sdp("m=audio 2000 RTP/AVP 0\r\nm=audio 2002 RTP/AVP 0\r\n"), &held);
        assert_eq!(laid.unwrap().slots, vec![Some(0), None, Some(1)]);
    }

    /// Transport only breaks ties: a live stream still takes no m-line
    /// offered at port 0, though that one is of its transport.
    #[test]
    fn a_live_stream_takes_a_live_m_line_of_another_transport_over_a_rejected_one_of_its_own() {
        let offer = media(&["audio 0 RTP/AVP 0", "audio 1002 RTP/SAVP 0"]);
        let laid = answer_layout(&sdp("m=audio 2000 RTP/AVP 0\r\n"), &offer, None);
        assert_eq!(laid.slots, vec![None, Some(0)]);
    }

    /// The held order binds before transport: the streams take the held
    /// m-lines of their transport where they all so fit in order, else each
    /// the next held m-line of its media type.
    #[test]
    fn the_held_order_binds_before_transport() {
        let held = media(&[
            "audio 1000 RTP/SAVP 0",
            "audio 1002 RTP/AVP 0",
            "video 1004 RTP/AVP 96",
            "audio 1006 RTP/AVP 0",
        ]);
        let plain_then_video = sdp("m=audio 2000 RTP/AVP 0\r\nm=video 2002 RTP/AVP 96\r\n");
        let laid = held_layout(&plain_then_video, &held).unwrap();
        assert_eq!(laid.slots, vec![None, Some(0), Some(1), None]);
        let held =
            media(&["audio 1000 RTP/SAVP 0", "audio 1002 RTP/AVP 0", "video 1004 RTP/AVP 96"]);
        let plain_then_secure = sdp("m=audio 2000 RTP/AVP 0\r\nm=audio 2002 RTP/SAVP 0\r\n");
        let laid = held_layout(&plain_then_secure, &held).unwrap();
        assert_eq!(laid.slots, vec![Some(0), Some(1), None]);
    }

    /// The port and its count go to 0, every other token kept, one space
    /// apart; a value already at port 0 leaves as written.
    #[test]
    fn a_rejected_m_value_sets_the_port_to_zero() {
        assert_eq!(rejected_m_value("audio 1000/2 RTP/AVP 0 8"), "audio 0 RTP/AVP 0 8");
        assert_eq!(rejected_m_value("video  1002\tRTP/SAVP 96"), "video 0 RTP/SAVP 96");
        assert_eq!(rejected_m_value("audio 0  RTP/AVP 0"), "audio 0  RTP/AVP 0");
        assert_eq!(rejected_m_value("audio 1000"), "audio 0");
    }

    #[test]
    fn streams_not_fitting_the_held_order_keep_their_positions() {
        let held =
            media(&["audio 1000 RTP/AVP 0", "video 1002 RTP/AVP 96", "audio 1004 RTP/AVP 0"]);
        let laid =
            held_layout(&sdp("m=video 2000 RTP/AVP 96\r\nm=video 2002 RTP/AVP 96\r\n"), &held);
        assert_eq!(laid.unwrap().slots, vec![Some(0), Some(1), None]);
    }
}
