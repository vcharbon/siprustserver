//! A relay leg's session plan and how two legs' plans differ (RFC 3264 §5-8),
//! for [`RelayedSessionPlanAgrees`](super::RelayedSessionPlanAgrees).

use std::collections::BTreeSet;

use sip_message::sdp_answer::payload_formats;
use sip_message::sdp_doc::MediaLine;

use super::doc::Doc;

/// One stream of a leg's plan: its position on that leg's `m=` table and the
/// answer's line there.
pub(super) struct Stream<'d> {
    at: usize,
    line: &'d MediaLine,
}

impl Stream<'_> {
    fn live(&self) -> bool {
        self.line.port != Some(0)
    }
}

/// The streams a round agreed, in table order: each `m=` line `offer` put up
/// (a port other than 0, or `bundle-only`, RFC 8843 §6) as `answer` states
/// it. A slot offered at port 0 carries no stream (RFC 3264 §5, §8.2) and an
/// answer line past the offer answers none (§6), unless the relay's `own`
/// answer states it live: then it is a stream the relay agreed, and in its plan.
/// `Reading` puts no PRACK-borne answer in its answers, so no answer rule judges one.
pub(super) fn agreed_streams<'d>(offer: &Doc, answer: &'d Doc, own: bool) -> Vec<Stream<'d>> {
    let put_up =
        |at: usize| {
            offer.doc.media.get(at).is_some_and(|m| {
                m.port != Some(0) || m.attributes.iter().any(|a| a == "bundle-only")
            })
        };
    answer
        .doc
        .media
        .iter()
        .enumerate()
        .map(|(at, line)| Stream { at, line })
        .filter(|s| put_up(s.at) || (own && s.live()))
        .collect()
}

/// One place of two plans laid on each other: a calling stream and the
/// called one it pairs with, or a stream one leg alone holds.
enum Laid<'p, 'd> {
    Pair(&'p Stream<'d>, &'p Stream<'d>),
    Calling(&'p Stream<'d>),
    Called(&'p Stream<'d>),
}

/// How the two legs' plans differ, one line each, empty where they agree.
///
/// Plans of one length pair stream by stream. Of different lengths, the
/// shorter is laid in order on the longer, whose surplus streams stay
/// unmatched wherever they sit, at the alignment with the fewest
/// differences; ties pair the earlier streams. Each pair holds one media
/// type, one rejection state and, live on both, the same payload formats; an
/// unmatched stream is rejected. A pair is named by its calling-leg position,
/// the called leg's beside it where the two differ; a stream one leg alone
/// holds, by its position on that leg.
pub(super) fn plan_differences(calling: &[Stream<'_>], called: &[Stream<'_>]) -> Vec<String> {
    let mut shape = Vec::new();
    let mut from_calling = Vec::new();
    let mut from_called = Vec::new();
    for laid in align(calling, called) {
        match laid {
            Laid::Pair(c, d) => {
                let at = pair_label(c, d);
                shape.extend(shape_of_pair(c, d).into_iter().map(|s| format!("{at}: {s}")));
                if let Some(f) = formats_beyond(c, d) {
                    from_calling.push(format!(
                        "{at}: {f} agreed on the calling leg, not on the called leg"
                    ));
                }
                if let Some(f) = formats_beyond(d, c) {
                    from_called.push(format!(
                        "{at}: {f} agreed on the called leg, not on the calling leg"
                    ));
                }
            }
            Laid::Calling(s) if s.live() => shape
                .push(format!("stream {}: live on the calling leg, absent from the other", s.at)),
            Laid::Called(s) if s.live() => shape.push(format!(
                "the called leg's stream {}: live on the called leg, absent from the other",
                s.at
            )),
            Laid::Calling(_) | Laid::Called(_) => {}
        }
    }
    shape.extend(from_calling);
    shape.extend(from_called);
    shape
}

/// The number of difference lines the pair of `c` (calling) and `d` (called)
/// yields.
fn pair_cost(c: &Stream<'_>, d: &Stream<'_>) -> usize {
    shape_of_pair(c, d).len()
        + usize::from(formats_beyond(c, d).is_some())
        + usize::from(formats_beyond(d, c).is_some())
}

/// The shorter plan laid in order on the longer at the fewest differences
/// (see [`plan_differences`]), in table order.
fn align<'p, 'd>(calling: &'p [Stream<'d>], called: &'p [Stream<'d>]) -> Vec<Laid<'p, 'd>> {
    let calling_longer = calling.len() >= called.len();
    let (long, short) = if calling_longer { (calling, called) } else { (called, calling) };
    let cost_of = |l: &Stream<'_>, s: &Stream<'_>| {
        if calling_longer {
            pair_cost(l, s)
        } else {
            pair_cost(s, l)
        }
    };
    let (n, m) = (long.len(), short.len());
    let mut fewest = vec![vec![usize::MAX; m + 1]; n + 1];
    for i in (0..=n).rev() {
        for j in (0..=m).rev().filter(|&j| n - i >= m - j) {
            fewest[i][j] = if j == m {
                long[i..].iter().filter(|s| s.live()).count()
            } else {
                let matched = cost_of(&long[i], &short[j]) + fewest[i + 1][j + 1];
                let skipped = if n - i > m - j {
                    usize::from(long[i].live()) + fewest[i + 1][j]
                } else {
                    usize::MAX
                };
                matched.min(skipped)
            };
        }
    }
    let mut out = Vec::with_capacity(n);
    let (mut i, mut j) = (0, 0);
    while i < n {
        let pairs = j < m && cost_of(&long[i], &short[j]) + fewest[i + 1][j + 1] == fewest[i][j];
        out.push(match (pairs, calling_longer) {
            (true, true) => Laid::Pair(&long[i], &short[j]),
            (true, false) => Laid::Pair(&short[j], &long[i]),
            (false, true) => Laid::Calling(&long[i]),
            (false, false) => Laid::Called(&long[i]),
        });
        j += usize::from(pairs);
        i += 1;
    }
    out
}

fn pair_label(calling: &Stream<'_>, called: &Stream<'_>) -> String {
    if calling.at == called.at {
        format!("stream {}", calling.at)
    } else {
        format!("stream {} (the called leg's {})", calling.at, called.at)
    }
}

/// How a pair differs in shape: media type, then rejection state.
fn shape_of_pair(c: &Stream<'_>, d: &Stream<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if !c.line.r#type.eq_ignore_ascii_case(&d.line.r#type) {
        out.push(format!(
            "{} on the calling leg, {} on the called leg",
            c.line.r#type, d.line.r#type
        ));
    }
    if c.live() != d.live() {
        let rejected = if c.live() { "called" } else { "calling" };
        out.push(format!("rejected on the {rejected} leg only"));
    }
    out
}

/// The payload formats `agreed` states beyond the ones `other` states, with
/// both live, joined; `None` where there is none.
fn formats_beyond(agreed: &Stream<'_>, other: &Stream<'_>) -> Option<String> {
    if !agreed.live() || !other.live() {
        return None;
    }
    let there: BTreeSet<String> = payload_formats(other.line).into_iter().collect();
    let beyond: Vec<String> =
        payload_formats(agreed.line).into_iter().filter(|f| !there.contains(f)).collect();
    (!beyond.is_empty()).then(|| beyond.join(", "))
}
