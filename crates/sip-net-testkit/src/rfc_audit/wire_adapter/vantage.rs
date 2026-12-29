//! Where a row reports its rule's findings: each bind's view judged, and the
//! findings kept at the lane the row's vantage names.

use super::*;

/// Run `rule` over `views` and keep the violated, non-relayed findings the
/// `vantage` predicate accepts for the bind the view belongs to, each charged
/// to the rule's `emitter` with its `taker` as the hop's other end, whatever
/// vantage reports it. Every non-relayed occasion at that vantage, violated or
/// not, is noted for the run's rule population.
fn at_vantage(
    pass: &AuditPass<'_>,
    views: &[&pass::Judged<'_>],
    rule: &dyn Obligation,
    vantage: impl Fn(&rfc_rules::Finding, &view::BindView) -> bool,
    detail: impl Fn(&rfc_rules::Finding, &str) -> String,
) -> Vec<PositionedFinding> {
    let mut out = Vec::new();
    for judged in views {
        let view = judged.view;
        for f in rule.eval(&judged.wire) {
            let (seq, cid) = &view.meta[f.anchor];
            if f.relayed || !vantage(&f, view) {
                continue;
            }
            crate::rfc_audit::occasions::note(&view.bind, &f);
            if !f.violated() {
                continue;
            }
            out.push((
                view.bind.clone(),
                format!("{}: {}", f.emitter, detail(&f, cid)),
                pass.positions().get(seq).copied(),
                Some(f.emitter.clone()),
                Some(f.taker.clone()),
            ));
        }
    }
    out
}

impl Live {
    /// The row's findings over the whole call's view, each reported at its
    /// taker's lane when the taker is a recorded bind, else at its emitter's.
    fn found_on_whole_call(
        &self,
        pass: &AuditPass<'_>,
        scoped_out: &HashSet<LaneKey>,
    ) -> Vec<PositionedFinding> {
        let recorded = pass.recorded().scoped(scoped_out);
        let pass::Judged { view, wire } = pass.whole_call();
        let explained = |f: &rfc_rules::Finding| match self.vantage {
            Vantage::EmitterUnlessLost(explained) => {
                explained(pass.loss_facts(), view, f).excuses()
            }
            _ => false,
        };
        let mut out = Vec::new();
        for f in self.id.rule().body.eval(wire) {
            if f.relayed || !(self.admits)(&f) || (f.violated() && explained(&f)) {
                continue;
            }
            let lane = if recorded.holds(&f.taker) { &f.taker } else { &f.emitter };
            crate::rfc_audit::occasions::note(lane, &f);
            if !f.violated() {
                continue;
            }
            let (seq, cid) = &view.meta[f.anchor];
            out.push((
                lane.clone(),
                format!("{}: {}", f.emitter, (self.detail)(&f, cid)),
                pass.positions().get(seq).copied(),
                Some(f.emitter.clone()),
                Some(f.taker.clone()),
            ));
        }
        out
    }

    /// The row's findings over `pass`, with the binds of `scoped_out` held as
    /// recorded parties: a consumer took their traffic out of the events, so
    /// what they sent is never judged at the lane that took it. The rules
    /// judge the audit-visible events; the loss facts are read only by the
    /// `…UnlessLost` vantages' explanations, and the requests re-sent below
    /// the recording only by a row [`with_resent_requests`](Live::with_resent_requests).
    pub(super) fn found(
        &self,
        pass: &AuditPass<'_>,
        scoped_out: &HashSet<LaneKey>,
    ) -> Vec<PositionedFinding> {
        let body = self.id.rule().body;
        let admits = self.admits;
        if self.whole_call {
            return self.found_on_whole_call(pass, scoped_out);
        }
        let views: Vec<_> = if self.per_party {
            pass.party_views()
        } else if self.resent {
            pass.resent_views().iter().collect()
        } else {
            pass.views().iter().collect()
        };
        let found = match self.vantage {
            Vantage::Emitter => {
                let recorded = pass.recorded().scoped(scoped_out);
                let falls_back = !self.proxy_only();
                at_vantage(
                    pass,
                    &views,
                    body,
                    |f, v| {
                        let own = !falls_back || recorded.holds(&f.emitter);
                        let at = if own { &f.emitter } else { &f.taker };
                        *at == v.bind && admits(f)
                    },
                    self.detail,
                )
            }
            Vantage::EmitterUnlessLost(explained) => {
                let recorded = pass.recorded().scoped(scoped_out);
                let facts = pass.loss_facts();
                at_vantage(
                    pass,
                    &views,
                    body,
                    |f, v| {
                        if recorded.holds(&f.emitter) {
                            return f.emitter == v.bind && admits(f);
                        }
                        f.taker == v.bind && admits(f) && !explained(facts, v, f).excuses()
                    },
                    self.detail,
                )
            }
            Vantage::EmitterOnly => {
                at_vantage(pass, &views, body, |f, v| f.emitter == v.bind && admits(f), self.detail)
            }
            Vantage::Taker => {
                at_vantage(pass, &views, body, |f, v| f.taker == v.bind && admits(f), self.detail)
            }
            Vantage::TakerUnlessLost(explained) => {
                let facts = pass.loss_facts();
                at_vantage(
                    pass,
                    &views,
                    body,
                    |f, v| f.taker == v.bind && admits(f) && !explained(facts, v, f).excuses(),
                    self.detail,
                )
            }
            Vantage::EitherEnd => at_vantage(
                pass,
                &views,
                body,
                |f, v| (f.emitter == v.bind || f.taker == v.bind) && admits(f),
                self.detail,
            ),
            Vantage::TakerElseEmitter(explained) => {
                let (recorded, facts) = (pass.recorded(), pass.loss_facts());
                let excused = |f: &rfc_rules::Finding, v: &_| {
                    explained.is_some_and(|explained| explained(facts, v, f).excuses())
                };
                at_vantage(
                    pass,
                    &views,
                    body,
                    |f, v| {
                        let at = if recorded.holds(&f.taker) { &f.taker } else { &f.emitter };
                        *at == v.bind && admits(f) && !excused(f, v)
                    },
                    self.detail,
                )
            }
        };
        match self.skip.lanes(pass) {
            None => found,
            Some(skipped) => {
                found.into_iter().filter(|(lane, ..)| !skipped.contains(lane)).collect()
            }
        }
    }
}
