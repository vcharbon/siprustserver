//! An agent's later descriptions on a dialog against its earlier ones (RFC 3264
//! §8, RFC 4566 §5.2), read off its session streams
//! ([`SessionStreams`](super::stream::SessionStreams)).

use sip_message::sdp_doc;

use sip_message::sdp_doc::SdpOrigin;

use crate::wire::{Kind, WireView};

use crate::rules::Obligation;

use super::reading::Reading;
use super::records::OriginStep;
use crate::verdict::{
    Decision, Evidence, Finding, PayloadTypeRemapped, ReOfferStreamsDropped, RuleId,
    SdpOriginDiverged,
};

/// **RFC 4566 §5.2 / RFC 3264 §8 — every session description an agent sends on
/// one dialog describes the SAME session, and its `sess-version` counts the
/// revisions.**
/// `o=<username> <sess-id> <sess-version> <nettype> <addrtype> <address>`
/// identifies it: a later description repeats all five identity
/// fields and raises `sess-version` by exactly one when the rest of the
/// description changed. An identical description may keep its version or
/// raise it by one: §8 only has an unchanged version promise an identical
/// description. Two descriptions are identical when their lines are
/// ([`same_lines`]). A changed identity makes the description a different session
/// the peer must treat as unrelated; a version that does not track the changes
/// leaves the peer unable to tell a re-offer from a repeat.
///
/// Charges the description's SENDER, against its own previous description on
/// that dialog — the description of the INVITE that created it where the
/// dialog has none yet. Each dialog is its own session (RFC 3261 §12), so two
/// forked dialogs of one INVITE never continue each other. An `OPTIONS` body and
/// a failure final's describe capabilities, no session (RFC 3261 §11.2,
/// §21.4.26), and are no step at all. A description whose `o=` line no reader
/// accepts settles nothing — the stream's predecessor is the last one that did.
///
/// A version gap the sender inherited is `relayed`: the description is one it
/// took verbatim on another call, and the versions missing are offers of that
/// session it took there and refused non-2xx.
pub struct SdpOriginContinuity;

impl Obligation for SdpOriginContinuity {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let mut out = Vec::new();
        let head = |s: &OriginStep<'_>, decision| Finding {
            rule: RuleId::SdpOriginContinuity,
            emitter: s.src.to_string(),
            taker: s.dst.to_string(),
            cseq: s.cseq,
            relayed: false,
            anchor: s.msg,
            decision,
        };
        for s in &seen.unreadable_origins {
            out.push(head(s, Decision::Undecidable("the description carries no readable o= line")));
        }
        for s in &seen.origin_steps {
            let (Some(now), Some(before)) = (
                seen.docs[s.msg].as_ref().and_then(|d| d.origin.as_ref()),
                seen.docs[s.prior].as_ref().and_then(|d| d.origin.as_ref()),
            ) else {
                continue;
            };
            let same_session = before.identifies_same_session(now);
            let body_changed = !same_lines(before, now);
            let delta = i128::from(now.session_version) - i128::from(before.session_version);
            let ok = same_session && (delta == 1 || (delta == 0 && !body_changed));
            let relayed = !ok && same_session && inherited_gap(wire, &seen, s, now, before);
            let decision = if ok {
                Decision::Compliant
            } else {
                Decision::Violated(Evidence::SdpOriginDiverged(SdpOriginDiverged {
                    origin_msg: s.msg,
                    origin_hop: wire.msgs[s.msg].hop,
                    origin_ts_us: wire.msgs[s.msg].at_us,
                    prior_origin_msg: s.prior,
                    origin_line: now.raw_origin_line.clone(),
                    prior_origin_line: before.raw_origin_line.clone(),
                    same_session,
                    body_changed,
                    session_version: now.session_version,
                    prior_session_version: before.session_version,
                }))
            };
            out.push(Finding { relayed, ..head(s, decision) });
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// Whether the sender of `s` inherited the `sess-version` gap after `before`:
/// `now` is a description it took verbatim on another call, and every version
/// missing between the two reached it there only on offers of that session it
/// refused with a non-2xx final, each of them. The originator's own sequence
/// is continuous; the relay forwarded none of what it refused (RFC 3264 §8,
/// RFC 3261 §14.1).
fn inherited_gap(
    wire: &WireView<'_>,
    seen: &Reading<'_>,
    s: &OriginStep<'_>,
    now: &SdpOrigin,
    before: &SdpOrigin,
) -> bool {
    let call = &wire.msgs[s.msg].call_id;
    let taken: Vec<(usize, &SdpOrigin)> = (0..s.msg)
        .filter(|&i| wire.msgs[i].dst == s.src && wire.msgs[i].call_id != *call)
        .filter_map(|i| Some((i, seen.docs[i].as_ref()?.origin.as_ref()?)))
        .collect();
    let refused = |offer: usize| {
        let o = &wire.msgs[offer];
        matches!(o.kind, Kind::Request { .. })
            && wire.msgs.iter().any(|r| {
                r.src == s.src
                    && r.call_id == o.call_id
                    && r.cseq == o.cseq
                    && r.cseq_method == o.cseq_method
                    && r.status().is_some_and(|status| status >= 300)
            })
    };
    let only_refused = |version: u64| {
        let mut carriers = taken.iter().filter(|(_, origin)| {
            origin.identifies_same_session(now) && origin.session_version == version
        });
        let first = carriers.next();
        first.is_some_and(|&(i, _)| refused(i)) && carriers.all(|&(i, _)| refused(i))
    };
    now.session_version > before.session_version.saturating_add(1)
        && taken.iter().any(|(_, origin)| {
            origin.raw_origin_line == now.raw_origin_line && same_lines(origin, now)
        })
        && (before.session_version + 1..now.session_version).all(only_refused)
}

/// Whether two descriptions state the same lines besides their `o=` lines. A
/// final line terminator ends the last line and states nothing: a description
/// framed as a multipart part reaches the reader without it, since the CRLF
/// before a boundary delimiter belongs to the delimiter (RFC 2046 §5.1.1).
fn same_lines(one: &SdpOrigin, other: &SdpOrigin) -> bool {
    fn lines(o: &SdpOrigin) -> &str {
        o.body_excluding_origin.strip_suffix('\n').unwrap_or(&o.body_excluding_origin)
    }
    lines(one) == lines(other)
}

/// **RFC 3264 §8 — an agent's later description carries at least as many `m=`
/// lines as the one before it.** A stream is removed by keeping its slot at
/// port 0, and a new one is appended BELOW the existing ones, so the stream
/// table only ever grows. A shorter table renumbers every stream below the
/// dropped one, and the peer applies the answer to the wrong streams.
///
/// Charges the description's SENDER, against its own previous description on
/// that dialog's session stream — answers included, since the table is the
/// agent's whatever message carries it. An answer holding exactly its offer's
/// m-lines (§6) follows a shorter table the offerer chose: that decrease is
/// the offerer's, charged on its offer. A description this vantage carried
/// no body for, or could not read, is no step of the stream at all, and
/// neither is an offer its peer refused with a non-2xx final: the session
/// stays as it was (§8).
pub struct ReOfferMLineCountMonotonic;

impl Obligation for ReOfferMLineCountMonotonic {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let follows_its_offer = |msg: usize, m_lines: usize| {
            seen.answers.iter().filter(|a| a.msg == msg).any(|a| {
                seen.round_docs(a).is_some_and(|(offer, _)| offer.doc.media.len() == m_lines)
            })
        };
        let mut out = Vec::new();
        for stream in &seen.sent_streams {
            let mut prior: Option<usize> = None;
            for (i, &msg) in stream.msgs.iter().enumerate() {
                let Some(now) = seen.docs[msg].as_ref() else { continue };
                let step = prior.filter(|_| i >= stream.own_from);
                if !seen.refused_offers.contains(&msg) {
                    prior = Some(msg);
                }
                let Some(prior) = step else { continue };
                let Some(before) = seen.docs[prior].as_ref() else { continue };
                let (prior_m_lines, m_lines) = (before.doc.media.len(), now.doc.media.len());
                let decision = if m_lines >= prior_m_lines || follows_its_offer(msg, m_lines) {
                    Decision::Compliant
                } else {
                    Decision::Violated(Evidence::ReOfferStreamsDropped(ReOfferStreamsDropped {
                        re_offer_msg: msg,
                        re_offer_hop: wire.msgs[msg].hop,
                        re_offer_ts_us: wire.msgs[msg].at_us,
                        prior_offer_msg: prior,
                        m_lines,
                        prior_m_lines,
                    }))
                };
                out.push(Finding {
                    rule: RuleId::ReOfferMLineCountMonotonic,
                    emitter: wire.msgs[msg].src.clone(),
                    taker: wire.msgs[msg].dst.clone(),
                    cseq: wire.msgs[msg].cseq,
                    relayed: false,
                    anchor: msg,
                    decision,
                });
            }
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// True iff two `a=rtpmap` encodings name ONE binding, read as the media type
/// under judgement spells them: the case-insensitive MIME subtype comparison of
/// RFC 4566 §6, over the canonical form [`sdp_doc::canonical_rtpmap`] gives each.
fn same_binding(media_type: &str, one: &str, other: &str) -> bool {
    sdp_doc::canonical_rtpmap(media_type, one)
        .eq_ignore_ascii_case(&sdp_doc::canonical_rtpmap(media_type, other))
}

/// **RFC 3264 §8.3.2 — a payload type an agent has bound to an encoding keeps
/// that encoding for the whole call.** The peer caches `a=rtpmap:<pt> <enc>`
/// and decodes by the cached binding, so re-binding a payload type — in a later
/// description or in a further `m=` block of the same one — decodes the
/// sender's media as the wrong codec. Two spellings of one binding are not a
/// re-bind (RFC 4566 §6): encoding names are MIME subtypes and compare
/// case-insensitively, and on an audio stream an absent channel count is one,
/// so `pcma`/`PCMA` and `PCMA/8000`/`PCMA/8000/1` each name a single binding.
/// The finding quotes the encodings the wire stated.
///
/// Charges the description's SENDER, against the bindings its own earlier
/// descriptions on that dialog's session stream stated. Every description it
/// sends is an occasion, the first included: the binding a description makes in
/// one `m=` block binds the rest of it too. One finding per description, naming every re-bound
/// payload type.
pub struct PayloadTypeMappingStable;

impl Obligation for PayloadTypeMappingStable {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let mut out = Vec::new();
        for stream in &seen.sent_streams {
            // Payload type → the encoding text this agent first bound it to.
            let mut bound: Vec<(String, String)> = Vec::new();
            for (i, &mi) in stream.msgs.iter().enumerate() {
                let Some(doc) = seen.docs[mi].as_ref() else { continue };
                let own = i >= stream.own_from;
                let mut payload_types = Vec::new();
                let mut prior_encodings = Vec::new();
                let mut encodings = Vec::new();
                for media in &doc.doc.media {
                    for (pt, enc) in sdp_doc::extract_rtpmaps(media) {
                        let first = bound.iter().find(|(p, _)| *p == pt).map(|(_, e)| e.clone());
                        match first {
                            None => bound.push((pt, enc)),
                            Some(prev) if !same_binding(&media.r#type, &prev, &enc) => {
                                payload_types.push(pt);
                                prior_encodings.push(prev);
                                encodings.push(enc);
                            }
                            Some(_) => {}
                        }
                    }
                }
                if !own {
                    continue;
                }
                let decision = if payload_types.is_empty() {
                    Decision::Compliant
                } else {
                    Decision::Violated(Evidence::PayloadTypeRemapped(PayloadTypeRemapped {
                        payload_type_msg: mi,
                        payload_type_hop: wire.msgs[mi].hop,
                        payload_type_ts_us: wire.msgs[mi].at_us,
                        payload_types,
                        prior_encodings,
                        encodings,
                    }))
                };
                out.push(Finding {
                    rule: RuleId::PayloadTypeMappingStable,
                    emitter: wire.msgs[mi].src.clone(),
                    taker: wire.msgs[mi].dst.clone(),
                    cseq: wire.msgs[mi].cseq,
                    relayed: false,
                    anchor: mi,
                    decision,
                });
            }
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}
