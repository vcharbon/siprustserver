//! Where a description's streams go among the m-lines a dialog's peer holds
//! (RFC 3264 §6, §8): an answer takes exactly the m-lines of the offer it
//! answers, position by position, and any other description keeps every
//! m-line the peer holds, a stream it no longer describes at port 0.
//!
//! A layout names, for each m-line the description leaves with, the stream of
//! the description it carries, or none: that m-line then leaves rejected
//! (port 0) as the layout states it, its media type, transport and formats
//! those of the m-line the peer holds there. A stream a layout places nowhere
//! does not leave.
//!
//! Pure and deterministic: no clocks, no randomness, no I/O.

use crate::sdp_doc::{media_line, parse_sdp_body, MediaLine};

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
/// offered live. An offered m-line no stream takes leaves rejected.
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
/// in order, in the next held m-line of its media type, a held m-line no
/// stream takes leaving rejected; where its streams do not so fit, each at
/// its own position, an m-line past its last one leaving rejected. `None`
/// where `sdp` describes at least as many streams.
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
/// media type; `None` where one finds none.
fn in_held_order(streams: &[MediaLine], held: &[String]) -> Option<Vec<Option<u32>>> {
    let held: Vec<MediaLine> = held.iter().map(|m| media_line(m)).collect();
    let mut slots: Vec<Option<u32>> = vec![None; held.len()];
    let mut next = 0;
    for (j, stream) in streams.iter().enumerate() {
        let i = next + held.get(next..)?.iter().position(|m| m.r#type == stream.r#type)?;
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
/// media type no earlier stream took: one offered live for a live stream,
/// any for a rejected one.
fn by_media_type(streams: &[MediaLine], offer_media: &[String]) -> Vec<Option<u32>> {
    let offered: Vec<MediaLine> = offer_media.iter().map(|m| media_line(m)).collect();
    let mut slots: Vec<Option<u32>> = vec![None; offered.len()];
    for (j, stream) in streams.iter().enumerate() {
        let live = stream.port != Some(0);
        let free = offered.iter().enumerate().position(|(i, m)| {
            slots.get(i) == Some(&None) && m.r#type == stream.r#type && (!live || m.port != Some(0))
        });
        if let (Some(i), Ok(j)) = (free, u32::try_from(j)) {
            if let Some(slot) = slots.get_mut(i) {
                *slot = Some(j);
            }
        }
    }
    slots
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

    #[test]
    fn streams_not_fitting_the_held_order_keep_their_positions() {
        let held =
            media(&["audio 1000 RTP/AVP 0", "video 1002 RTP/AVP 96", "audio 1004 RTP/AVP 0"]);
        let laid =
            held_layout(&sdp("m=video 2000 RTP/AVP 96\r\nm=video 2002 RTP/AVP 96\r\n"), &held);
        assert_eq!(laid.unwrap().slots, vec![Some(0), Some(1), None]);
    }
}
