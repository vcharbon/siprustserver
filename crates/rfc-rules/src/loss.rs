//! Loss explanations: the one home of every reading of a lost copy. A rule
//! judges the [`Msg`](crate::Msg) stream alone and never sees a loss; where a
//! finding may rest on a copy the loss model dropped, its consumer asks the
//! explanation of that question here, over the [`LossFacts`] its lane's
//! provider recorded beside the stream.
//!
//! One function per question, each answering three ways ([`Explanation`]). A
//! hold explains nothing. The capture census supplies no loss facts.

mod facts;
mod owed_at_taker;
mod owed_final;
mod own_request;
mod peer_charged;
mod relayed;
mod resent;
mod stepped;

pub use facts::{Datagram, Fate, Ident, LossFacts, Marks, Origin, Side};
pub use owed_at_taker::{ack_missing, notify_missing, prack_missing};
pub use owed_final::{owed_final_answered_481, owed_final_lost, Owed};
pub use own_request::{
    refused_on_an_ended_dialog, refused_out_of_order, unanswered_as_the_dialog_ended,
};
pub use peer_charged::{
    cseq_backwards, cseq_gap, final_tag_of_a_lost_provisional, re_invite_over_a_lost_ack,
    reliable_1xx_retransmitted_over_a_loss, request_on_an_ended_dialog, DialogEnd,
};
pub use relayed::{
    other_leg_answer_unseen_over_a_loss, other_leg_released_over_a_loss, relayed_refusal,
};
pub use resent::sent_before_over_a_loss;
pub use stepped::stepped_over_lost_descriptions;

/// What a vantage's loss facts say of a finding that may rest on a lost copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Explanation {
    /// A recorded loss explains it: the finding is no offence.
    Explained,
    /// No recorded loss explains it: the finding stands.
    NotExplained,
    /// A recorded loss of the message the finding rests on stands, and this
    /// vantage lacks the fact that would tell whether it explains the finding.
    /// The finding is excused, as the recorded loss alone excuses it.
    CannotTell,
}

impl Explanation {
    /// Whether the finding is excused: explained, or resting on a recorded
    /// loss this vantage cannot tell more of.
    pub fn excuses(self) -> bool {
        self != Explanation::NotExplained
    }

    fn told(explained: bool) -> Explanation {
        if explained {
            Explanation::Explained
        } else {
            Explanation::NotExplained
        }
    }
}

#[cfg(test)]
mod tests;
