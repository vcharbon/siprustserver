//! The payloads of the evidence on offer/answer rounds (RFC 3264): an
//! answer against its offer, and a description against its sender's
//! previous ones.
//!
//! Each is a newtype variant's payload of the untagged [`Evidence`](super::Evidence),
//! serialized as its own flat object.

use serde::{Deserialize, Serialize};

/// The ACK that carried a session description onto an offer/answer round
/// already holding both halves.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `ack_body_msg`/`streams`, so no other payload deserializes into it; and
/// every other variant requires a key it has not (`ack_msg`,
/// `ack_require_msg`, `ack_route_msg`, `bodiless_prack_msg`, …), so none
/// absorbs this one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckBodyOnClosedRound {
    /// Index into the view's `msgs` of the ACK the emitter sent.
    pub ack_body_msg: usize,
    pub ack_body_hop: usize,
    pub ack_body_ts_us: u64,
    /// Index into the view's `msgs` of the description that opened the
    /// round, and of the one that closed it — the two halves that left the
    /// ACK nothing to deliver.
    pub offer_msg: usize,
    pub answer_msg: usize,
    /// The ACK body's stream table as `<media>/<transport>` rows, in
    /// document order. Empty where the description holds no `m=` line.
    pub streams: Vec<String>,
}

/// The non-failure final an answerer sent on a round it took an offer for,
/// carrying no session description while none bound the dialog yet.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `unanswered_final_msg`/`offered_streams`, so no other payload
/// deserializes into it; and every other variant requires a key it has not
/// (`ack_body_msg`, `second_answer_msg`, `answer_stream_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfferLeftUnanswered {
    /// Index into the view's `msgs` of the description-less final the
    /// emitter sent.
    pub unanswered_final_msg: usize,
    pub unanswered_final_hop: usize,
    pub unanswered_final_ts_us: u64,
    pub status: u16,
    /// Index into the view's `msgs` of the description that opened the
    /// round this final closes.
    pub offer_msg: usize,
    /// The offer's stream table as `<media>/<transport>` rows, in document
    /// order — what the final left unanswered. Empty where the offer holds
    /// no `m=` line.
    pub offered_streams: Vec<String>,
}

/// The ACK an agent sent on a delayed-offer round carrying no answer.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `unanswering_ack_msg`/`delayed_offer_msg`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelayedOfferUnanswered {
    /// Index into the view's `msgs` of the answerless ACK.
    pub unanswering_ack_msg: usize,
    pub unanswering_ack_hop: usize,
    pub unanswering_ack_ts_us: u64,
    /// Index into the view's `msgs` of the 2xx that carried the offer.
    pub delayed_offer_msg: usize,
}

/// The second binding description an agent put on one dialog's INVITE
/// exchange, stating a transport plan its first did not: a second answer, or
/// a 2xx description after its reliable provisional's offer was answered in a
/// PRACK (RFC 3261 §13.2.1).
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `second_answer_msg`/`first_plan`, so no other payload deserializes into
/// it; and every other variant requires a key it has not (`ack_body_msg`,
/// `answer_stream_msg`, `m_count_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecondAnswerDiverged {
    /// Index into the view's `msgs` of the second answer the emitter sent.
    pub second_answer_msg: usize,
    pub second_answer_hop: usize,
    pub second_answer_ts_us: u64,
    /// Index into the view's `msgs` of the description that opened the
    /// round, and of the emitter's first binding description on this dialog
    /// — the plan the peer is acting on: the answer that closed the round, or
    /// the reliable provisional that offered, which both then name.
    pub offer_msg: usize,
    pub first_answer_msg: usize,
    /// Each answer's transport plan: the session `c=` line, then one row
    /// per stream as `<media> <port> <transport> <formats>` with the
    /// stream's own `c=` where it states one. They differ, or there is no
    /// hit.
    pub first_plan: Vec<String>,
    pub second_plan: Vec<String>,
}

/// The answer that gave an offered stream a different media type or
/// transport.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `answer_stream_msg`/`stream_indexes`, so no other payload deserializes
/// into it; and every other variant requires a key it has not
/// (`ack_body_msg` included — the only other variant naming an `offer_msg`
/// also requires that one).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerStreamRetyped {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub answer_stream_msg: usize,
    pub answer_stream_hop: usize,
    pub answer_stream_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// The offered stream positions the answer re-typed or re-transported,
    /// ascending and never empty on a hit.
    pub stream_indexes: Vec<usize>,
    /// Per entry of `stream_indexes`, that stream's `"<media> <port>
    /// <proto>"` as the offer and as the answer spelled it (the port `?`
    /// where the `m=` line carried no readable one). The three vectors are
    /// the same length and read together.
    pub offered: Vec<String>,
    pub answered: Vec<String>,
}

/// The answer that kept a stream live with no media format of its offer.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `disjoint_answer_msg`/`offered_formats`, so no other payload deserializes
/// into it; and every other variant requires a key it has not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerFormatsDisjoint {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub disjoint_answer_msg: usize,
    pub disjoint_answer_hop: usize,
    pub disjoint_answer_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// The offered stream positions the answer kept live on formats the offer
    /// did not list, ascending and never empty on a hit.
    pub stream_indexes: Vec<usize>,
    /// Per entry of `stream_indexes`, that stream's payload formats as the
    /// offer and as the answer listed them, space-separated. The three
    /// vectors are the same length and read together.
    pub offered_formats: Vec<String>,
    pub answered_formats: Vec<String>,
}

/// The session description whose `o=` line does not continue the sender's
/// own on that call.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `origin_msg`/`prior_origin_line`, so no other payload deserializes into
/// it; and every other variant requires a key it has not (`ack_body_msg`,
/// `answer_stream_msg`, `offer_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdpOriginDiverged {
    /// Index into the view's `msgs` of the description the emitter sent.
    pub origin_msg: usize,
    pub origin_hop: usize,
    pub origin_ts_us: u64,
    /// Index into the view's `msgs` of the emitter's previous description
    /// with a readable `o=` line on this call.
    pub prior_origin_msg: usize,
    /// The two `o=` lines as the wire spelled them, leading `o=` included.
    pub origin_line: String,
    pub prior_origin_line: String,
    /// The five identity fields agree — the offence is the version alone.
    /// False means the description names a different session outright.
    pub same_session: bool,
    /// Everything BUT the `o=` line changed, which is what §8 has the
    /// version count: a changed description owes `prior + 1`, an unchanged
    /// one `prior` or `prior + 1`.
    pub body_changed: bool,
    pub session_version: u64,
    pub prior_session_version: u64,
}

/// The offer an agent sent while an offer of its own was still unanswered.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `new_offer_msg`/`pending_offer_msg`, so no other payload deserializes
/// into it; and every other variant requires a key it has not
/// (`ack_body_msg`, `answer_stream_msg`, `origin_msg`, `offer_msg`
/// included — the variants naming an `offer_msg` all require one of those).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfferWhilePending {
    /// Index into the view's `msgs` of the offer the emitter sent.
    pub new_offer_msg: usize,
    pub new_offer_hop: usize,
    pub new_offer_ts_us: u64,
    /// Index into the view's `msgs` of the emitter's own earlier offer that
    /// had drawn no answer when this one went out, and the CSeq number of
    /// the transaction that one rode.
    pub pending_offer_msg: usize,
    pub pending_offer_cseq: u32,
}

/// The answer whose `m=` line count is not the offer's.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `m_count_msg`/`offer_m_lines`, so no other payload deserializes into it;
/// and every other variant requires a key it has not (`answer_stream_msg`,
/// `ack_body_msg`, `new_offer_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerMLineCountDiffers {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub m_count_msg: usize,
    pub m_count_hop: usize,
    pub m_count_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// How many `m=` lines each description carried. They differ, or there
    /// is no hit.
    pub offer_m_lines: usize,
    pub answer_m_lines: usize,
    /// Each description's stream table as `<media>/<transport>` rows, in
    /// document order — what the two ends now disagree about.
    pub offered_streams: Vec<String>,
    pub answered_streams: Vec<String>,
}

/// The answer whose `t=` line is not the offer's.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `t_line_msg`/`offer_t_line`, so no other payload deserializes into it;
/// and every other variant requires a key it has not (`m_count_msg`,
/// `answer_stream_msg`, `ack_body_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerTLineDiffers {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub t_line_msg: usize,
    pub t_line_hop: usize,
    pub t_line_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// The `t=` line each description carried, `""` where it carried none.
    /// They differ, or there is no hit.
    pub offer_t_line: String,
    pub answer_t_line: String,
}

/// The answer that gave an offered stream position a different media type.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `media_type_msg`/`offered_types`, so no other payload deserializes into
/// it; and every other variant requires a key it has not
/// (`answer_stream_msg`, `m_count_msg`, `t_line_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerMediaTypeMismatched {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub media_type_msg: usize,
    pub media_type_hop: usize,
    pub media_type_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// The stream positions the two descriptions typed differently,
    /// ascending and never empty on a hit.
    pub stream_indexes: Vec<usize>,
    /// Per entry of `stream_indexes`, the `<media>` token the offer and the
    /// answer put there. The three vectors are the same length and read
    /// together.
    pub offered_types: Vec<String>,
    pub answered_types: Vec<String>,
}

/// The answer whose direction attribute the offer's does not admit.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `direction_msg`/`offered_directions`, so no other payload deserializes
/// into it; and every other variant requires a key it has not
/// (`media_type_msg`, `answer_stream_msg`, `m_count_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectionPairInvalid {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub direction_msg: usize,
    pub direction_hop: usize,
    pub direction_ts_us: u64,
    /// Index into the view's `msgs` of the offer it answers.
    pub offer_msg: usize,
    /// The stream positions whose direction pair §6.1 does not admit,
    /// ascending and never empty on a hit.
    pub stream_indexes: Vec<usize>,
    /// Per entry of `stream_indexes`, the direction token the offer and the
    /// answer stated (an absent attribute reads `sendrecv`, the default
    /// §6.1 states). The three vectors are the same length.
    pub offered_directions: Vec<String>,
    pub answered_directions: Vec<String>,
}

/// The answer that rejected a stream with an `m=` line listing no format.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `rejected_stream_msg`/`rejected_rows`, so no other payload deserializes
/// into it; and every other variant requires a key it has not
/// (`direction_msg`, `media_type_msg`, `answer_stream_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedStreamWithoutFormat {
    /// Index into the view's `msgs` of the answer the emitter sent.
    pub rejected_stream_msg: usize,
    pub rejected_stream_hop: usize,
    pub rejected_stream_ts_us: u64,
    /// The answer's stream positions rejected at port 0 with no format
    /// token, ascending and never empty on a hit.
    pub stream_indexes: Vec<usize>,
    /// Per entry of `stream_indexes`, that stream's `"<media> <port>
    /// <proto>"` as the answer spelled it. The two vectors are the same
    /// length.
    pub rejected_rows: Vec<String>,
}

/// The description that carried fewer `m=` lines than its sender's previous
/// one on the call.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `re_offer_msg`/`prior_m_lines`, so no other payload deserializes into
/// it; and every other variant requires a key it has not (`m_count_msg`,
/// `origin_msg`, `new_offer_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReOfferStreamsDropped {
    /// Index into the view's `msgs` of the description the emitter sent.
    pub re_offer_msg: usize,
    pub re_offer_hop: usize,
    pub re_offer_ts_us: u64,
    /// Index into the view's `msgs` of the emitter's previous description
    /// on this call — the stream table this one had to keep.
    pub prior_offer_msg: usize,
    /// How many `m=` lines each carried: `m_lines < prior_m_lines`, or
    /// there is no hit.
    pub m_lines: usize,
    pub prior_m_lines: usize,
}

/// The description that rebound a payload type its sender had already bound
/// to another encoding on the call.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `payload_type_msg`/`payload_types`, so no other payload deserializes
/// into it; and every other variant requires a key it has not
/// (`re_offer_msg`, `origin_msg`, `zero_port_msg` included).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadTypeRemapped {
    /// Index into the view's `msgs` of the description the emitter sent.
    pub payload_type_msg: usize,
    pub payload_type_hop: usize,
    pub payload_type_ts_us: u64,
    /// The payload types it rebound, in the order the description states
    /// them and never empty on a hit.
    pub payload_types: Vec<String>,
    /// Per entry of `payload_types`, the encoding the sender's earlier
    /// description bound it to and the one this description states. The
    /// three vectors are the same length and read together.
    pub prior_encodings: Vec<String>,
    pub encodings: Vec<String>,
}

/// The description whose streams are held (`c=` unspecified) AND rejected
/// (port 0) at once. ONE finding per description, naming every stream at
/// fault.
///
/// Untagged and unambiguous both ways: it is the only variant carrying
/// `held_stream_msg`/`held_streams`, so no other payload deserializes into
/// it; and every other variant requires a key it has not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeldAndRejectedStreams {
    /// Index into the view's `msgs` of the description the emitter sent.
    pub held_stream_msg: usize,
    pub held_stream_hop: usize,
    pub held_stream_ts_us: u64,
    /// The offending `m=` positions, 0-based, ascending and never empty on
    /// a hit.
    pub held_stream_indexes: Vec<usize>,
    /// Per entry of `held_stream_indexes`, the stream's media type and the
    /// `c=` value that applied to it. The three vectors are the same length
    /// and read together.
    pub held_streams: Vec<String>,
    pub held_c_lines: Vec<String>,
}
