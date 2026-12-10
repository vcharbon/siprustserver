//! The lane whose losses a table test's vantage reads.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rfc_rules::loss::{Datagram, Fate, Ident, LossFacts, Marks, Side};
use rfc_rules::Kind;
use sip_message::SipRequest;

use super::{CALL, PEER, UA};
use crate::dialogs::{DialogEnd, LaneLosses, LossVantage};

/// A lane's loss facts as a table test states them.
#[derive(Default)]
pub(super) struct Lane {
    /// The requests [`request`](super::request) builds (CSeq, method,
    /// From-tag, To-tag) of which a copy was lost on its way from [`PEER`] to
    /// the UA, at places 0, 1, … in order.
    pub(super) lost: Vec<(u32, &'static str, &'static str, &'static str)>,
    /// The end the peer's record shows it learned of at place 100, after
    /// every loss.
    pub(super) learned: Option<DialogEnd>,
    /// The lane's place now, on a lane whose places the table stamps; on any
    /// other, its record shows the first request above any arrive at place
    /// 100, after every loss.
    pub(super) now: Option<Arc<AtomicU64>>,
}

impl LaneLosses for Lane {
    fn facts(&self) -> LossFacts {
        let copy = |(at, &(cseq, method, from, to)): (usize, &(u32, &str, &str, &str))| Datagram {
            ident: Ident {
                src: PEER.to_string(),
                dst: UA.to_string(),
                kind: Kind::Request { method: method.to_string() },
                call_id: CALL.to_string(),
                cseq,
                cseq_method: method.to_string(),
                branch: Some(format!("z9hG4bK-{cseq}{method}")),
                from_tag: Some(from.to_string()),
                to_tag: Some(to.to_string()),
                rseq: None,
            },
            marks: Marks::default(),
            fate: Fate::Lost,
            side: Side::Taker,
            at: at as u64,
        };
        LossFacts {
            datagrams: self.lost.iter().enumerate().map(copy).collect(),
            ..LossFacts::default()
        }
    }

    fn stamp(&self) -> Option<u64> {
        self.now.as_ref().map(|now| now.load(Ordering::SeqCst))
    }

    fn end_known_at(&self, _: &SipRequest, end: DialogEnd) -> Option<u64> {
        (self.now.is_none() && self.learned == Some(end)).then_some(100)
    }

    fn higher_arrival(&self, _: SocketAddr, _: &SipRequest) -> Option<u64> {
        self.now.is_none().then_some(100)
    }
}

impl Lane {
    /// The UA's vantage on this lane.
    pub(super) fn vantage(self) -> LossVantage {
        LossVantage::new(UA, Arc::new(self))
    }
}
