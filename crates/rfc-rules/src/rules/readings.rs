//! The walks of one view that more than one rule reads, each built on its
//! first read and read unchanged by every later rule: a rule's findings over
//! a shared view are its findings over a view of its own.

use std::cell::OnceCell;
use std::fmt;
use std::rc::Rc;

use crate::wire::WireView;

use super::branch::BranchReading;
use super::cancel::UacReading;
use super::correlation::Parties;
use super::sent_by::SentBys;
use super::sides::Sides;
use super::subscription_reading::SubscriptionReading;
use super::{ack, cseq, dialog, offer_answer, prack};

/// The readings of one [`WireView`], held by it.
#[derive(Default)]
pub(crate) struct Readings<'a> {
    parties: OnceCell<Rc<Parties<'a>>>,
    sides: OnceCell<Sides<'a>>,
    sent_bys: OnceCell<Rc<SentBys<'a>>>,
    branches: OnceCell<BranchReading<'a>>,
    uac: OnceCell<UacReading<'a>>,
    subscriptions: OnceCell<SubscriptionReading<'a>>,
    acks: OnceCell<ack::Reading<'a>>,
    cseqs: OnceCell<cseq::Reading<'a>>,
    dialogs: OnceCell<dialog::Reading<'a>>,
    offers: OnceCell<offer_answer::Reading<'a>>,
    pracks: OnceCell<prack::Reading<'a>>,
}

impl fmt::Debug for Readings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Readings")
    }
}

impl<'a> WireView<'a> {
    /// The user agent each endpoint acts as.
    pub(crate) fn parties(&self) -> &Rc<Parties<'a>> {
        self.readings.parties.get_or_init(|| Rc::new(Parties::joining(self.msgs, self.sides())))
    }

    /// The request each response answers.
    pub(crate) fn sides(&self) -> &Sides<'a> {
        self.readings.sides.get_or_init(|| Sides::of(self.msgs))
    }

    /// The sent-by each request states.
    pub(crate) fn sent_bys(&self) -> &Rc<SentBys<'a>> {
        self.readings.sent_bys.get_or_init(|| Rc::new(SentBys::of(self.msgs)))
    }

    /// What each endpoint did on each branch it drove.
    pub(super) fn branches(&self) -> &BranchReading<'a> {
        self.readings.branches.get_or_init(|| BranchReading::of(self))
    }

    /// The client transactions each endpoint drove.
    pub(crate) fn uac(&self) -> &UacReading<'a> {
        self.readings.uac.get_or_init(|| UacReading::of(self))
    }

    /// The subscriptions the view holds.
    pub(crate) fn subscriptions(&self) -> &SubscriptionReading<'a> {
        self.readings.subscriptions.get_or_init(|| SubscriptionReading::of(self))
    }

    /// The INVITE handshakes, as the ACK rules read them.
    pub(super) fn acks(&self) -> &ack::Reading<'a> {
        self.readings.acks.get_or_init(|| ack::Reading::of(self))
    }

    /// The CSeq streams.
    pub(super) fn cseqs(&self) -> &cseq::Reading<'a> {
        self.readings.cseqs.get_or_init(|| cseq::Reading::of(self))
    }

    /// The dialogs and their remote targets.
    pub(super) fn dialogs(&self) -> &dialog::Reading<'a> {
        self.readings.dialogs.get_or_init(|| dialog::Reading::of(self))
    }

    /// The offer/answer rounds.
    pub(super) fn offers(&self) -> &offer_answer::Reading<'a> {
        self.readings.offers.get_or_init(|| offer_answer::Reading::of(self))
    }

    /// The reliable provisionals and their PRACKs.
    pub(super) fn pracks(&self) -> &prack::Reading<'a> {
        self.readings.pracks.get_or_init(|| prack::Reading::of(self))
    }
}
