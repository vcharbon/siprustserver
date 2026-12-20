//! The payload formats an answer keeps against its offer's (RFC 3264 §6.1).

use std::collections::BTreeSet;

use sip_message::sdp_answer::payload_formats;
use sip_message::sdp_doc::MediaLine;

use crate::rules::Obligation;
use crate::verdict::{AnswerFormatsDisjoint, Decision, Evidence, Finding, RuleId};
use crate::wire::WireView;

use super::closed::closed_rounds;
use super::reading::Reading;

/// Encodings that carry no media of their own: DTMF events (RFC 4733), comfort
/// noise (RFC 3389), redundancy (RFC 2198), forward error correction (RFC
/// 5109, RFC 8627, RFC 3009) and retransmission (RFC 4588). Sharing one of
/// them alone gives the two ends no codec to exchange media in.
const AUXILIARY: [&str; 7] =
    ["telephone-event", "cn", "red", "ulpfec", "flexfec", "parityfec", "rtx"];

/// The media codecs a stream lists: its payload formats by encoding (a static
/// format by its RFC 3551 assignment, a dynamic one by its `rtpmap`), the
/// auxiliary ones left out.
fn media_codecs(m: &MediaLine) -> BTreeSet<String> {
    payload_formats(m)
        .into_iter()
        .filter(|f| !AUXILIARY.contains(&f.split('/').next().unwrap_or_default()))
        .collect()
}

/// **RFC 3264 §6.1 — an answered live stream shares a media codec with its
/// offer.** The answerer keeps a stream only on a format both ends can send
/// and receive; an answer may list formats the offer lacks, but a live stream
/// whose every media codec is one the offerer never listed leaves the two
/// ends no common format. A shared telephone-event, comfort noise,
/// redundancy, FEC or retransmission format alone carries no media.
///
/// Judged on every round an answerer closes, whichever message carried its
/// answer (a response, an ACK, a PRACK), over the positions both descriptions
/// hold with a live port on each. An offered stream listing no media codec
/// asks for none, and is no occasion. Charges the ANSWERER; one finding per
/// answer, naming every disjoint stream.
pub struct AnswerSharesAFormat;

impl Obligation for AnswerSharesAFormat {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let msgs = wire.msgs;
        let seen = Reading::of(msgs);
        let mut out = Vec::new();
        for round in closed_rounds(msgs, &seen) {
            let (Some(offer), Some(answer)) =
                (seen.docs[round.offer].as_ref(), seen.docs[round.answer].as_ref())
            else {
                continue;
            };
            let mut stream_indexes = Vec::new();
            let mut offered_formats = Vec::new();
            let mut answered_formats = Vec::new();
            for (i, (o, n)) in offer.doc.media.iter().zip(answer.doc.media.iter()).enumerate() {
                if matches!(o.port, None | Some(0)) || matches!(n.port, None | Some(0)) {
                    continue;
                }
                let offered = media_codecs(o);
                if offered.is_empty() || !offered.is_disjoint(&media_codecs(n)) {
                    continue;
                }
                stream_indexes.push(i);
                offered_formats.push(payload_formats(o).join(" "));
                answered_formats.push(payload_formats(n).join(" "));
            }
            let m = &msgs[round.answer];
            let decision = if stream_indexes.is_empty() {
                Decision::Compliant
            } else {
                Decision::Violated(Evidence::AnswerFormatsDisjoint(AnswerFormatsDisjoint {
                    disjoint_answer_msg: round.answer,
                    disjoint_answer_hop: m.hop,
                    disjoint_answer_ts_us: m.at_us,
                    offer_msg: round.offer,
                    stream_indexes,
                    offered_formats,
                    answered_formats,
                }))
            };
            out.push(Finding {
                rule: RuleId::AnswerSharesAFormat,
                emitter: m.src.clone(),
                taker: m.dst.clone(),
                cseq: msgs[round.offer].cseq,
                relayed: false,
                anchor: round.answer,
                decision,
            });
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}
