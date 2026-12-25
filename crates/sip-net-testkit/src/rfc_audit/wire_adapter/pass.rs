//! One audit pass over a recorded event list: the projections every live row
//! reads, each built at most once however many rows the pass runs.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

use layer_harness::{LaneKey, Stamped};
use rfc_rules::loss::LossFacts;
use rfc_rules::{Observation, WireView};

use crate::contracts::{audit_visible_event, SignalingNetworkEvent};
use crate::report::wire_positions_by_stamp;
use crate::rfc_audit::recorded::Recorded;
use crate::rfc_audit::relay_lanes::relay_lanes;
use crate::types::UaRole;

use super::party_view;
use super::view::{bind_views, observation, BindView};

/// What a pass's bind views are read from, owned beside the pass that borrows
/// it: the messages projected per bind, each set built at most once.
#[derive(Default)]
pub struct Projections {
    views: OnceCell<Vec<Projected>>,
    resent_views: OnceCell<Vec<Projected>>,
    party_views: OnceCell<Vec<Option<Projected>>>,
    whole_call: OnceCell<Projected>,
}

/// One view's messages and the closed observation over them.
type Projected = (BindView, Observation);

/// One view as every rule of the pass judges it: the bind it belongs to, and
/// the wire view whose readings those rules share.
pub(super) struct Judged<'e> {
    pub(super) view: &'e BindView,
    pub(super) wire: WireView<'e>,
}

impl<'e> Judged<'e> {
    fn of((view, obs): &'e Projected) -> Self {
        Judged { view, wire: WireView::new(&view.msgs, obs) }
    }
}

/// The shared projection of one recorded event list. A consumer that runs
/// several cross-message rules over one list builds one pass and hands it to
/// each ([`CrossMessageAuditRule::check_pass`](crate::CrossMessageAuditRule::check_pass));
/// every projection is built on first read and read unchanged by every later
/// rule, so a rule's findings over a shared pass are its findings over a
/// pass of its own.
pub struct AuditPass<'e> {
    projections: &'e Projections,
    all: &'e [Stamped<SignalingNetworkEvent>],
    visible: Cow<'e, [Stamped<SignalingNetworkEvent>]>,
    positions: OnceCell<HashMap<u64, usize>>,
    views: OnceCell<Vec<Judged<'e>>>,
    resent_views: OnceCell<Vec<Judged<'e>>>,
    party_views: OnceCell<Vec<Option<Judged<'e>>>>,
    whole_call: OnceCell<Judged<'e>>,
    recorded: OnceCell<Recorded>,
    loss_facts: OnceCell<LossFacts>,
    relay_lanes: OnceCell<HashSet<LaneKey>>,
    proxy_only_lanes: OnceCell<HashSet<LaneKey>>,
}

impl<'e> AuditPass<'e> {
    /// The pass over `events`, its views projected into `projections`, fresh
    /// for this pass. The rules judge the audit-visible events; the
    /// arrivals the loss model dropped and the re-sends below the recording
    /// stay readable as loss facts, and the re-sent requests in the views
    /// the one-final rule reads.
    pub fn new(
        projections: &'e Projections,
        events: &'e [Stamped<SignalingNetworkEvent>],
    ) -> AuditPass<'e> {
        let visible = if events.iter().all(|s| audit_visible_event(&s.event)) {
            Cow::Borrowed(events)
        } else {
            Cow::Owned(events.iter().filter(|s| audit_visible_event(&s.event)).cloned().collect())
        };
        AuditPass {
            projections,
            all: events,
            visible,
            positions: OnceCell::new(),
            views: OnceCell::new(),
            resent_views: OnceCell::new(),
            party_views: OnceCell::new(),
            whole_call: OnceCell::new(),
            recorded: OnceCell::new(),
            loss_facts: OnceCell::new(),
            relay_lanes: OnceCell::new(),
            proxy_only_lanes: OnceCell::new(),
        }
    }

    /// The event list the pass was built over.
    pub fn events(&self) -> &'e [Stamped<SignalingNetworkEvent>] {
        self.all
    }

    /// The 1-based wire-entry position of each audit-visible event's stamp.
    pub(super) fn positions(&self) -> &HashMap<u64, usize> {
        self.positions.get_or_init(|| {
            built("positions");
            wire_positions_by_stamp(&self.visible)
        })
    }

    /// Every bind's view of the audit-visible events, in first-sighting
    /// order, with its closed observation.
    pub(super) fn views(&self) -> &[Judged<'e>] {
        self.views.get_or_init(|| {
            let projected = self.projections.views.get_or_init(|| {
                built("views");
                project(self.visible.iter())
            });
            projected.iter().map(Judged::of).collect()
        })
    }

    /// Every bind's view as [`views`](Self::views), with the requests each
    /// bind re-sent below the recording: when every copy of a request
    /// reached its taker, which no audit-visible event states. The views
    /// themselves where the recording holds no such re-send.
    pub(super) fn resent_views(&self) -> &[Judged<'e>] {
        let resent = |e: &SignalingNetworkEvent| matches!(e, SignalingNetworkEvent::ReEmit { .. });
        if !self.all.iter().any(|s| resent(&s.event)) {
            return self.views();
        }
        self.resent_views.get_or_init(|| {
            let projected = self.projections.resent_views.get_or_init(|| {
                built("resent_views");
                project(
                    self.all.iter().filter(|s| audit_visible_event(&s.event) || resent(&s.event)),
                )
            });
            projected.iter().map(Judged::of).collect()
        })
    }

    /// Every bind's view, merged with the views of the binds one party holds
    /// with it ([`rfc_rules::rules::correlation::Parties`]): a party that
    /// sends from one socket and listens on another is judged on its whole
    /// stream. The view of a bind no other shares a party with is its own.
    pub(super) fn party_views(&self) -> Vec<&Judged<'e>> {
        let merged = self.party_views.get_or_init(|| {
            let projected = self.projections.party_views.get_or_init(|| {
                built("party_views");
                let own = self.own_views();
                let joined = party_view::joined(&own);
                own.iter()
                    .map(|v| {
                        let members = joined.get(&v.bind)?;
                        let view = party_view::merged(v, members, &own);
                        let obs = observation(&view.msgs, None);
                        Some((view, obs))
                    })
                    .collect()
            });
            projected.iter().map(|p| p.as_ref().map(Judged::of)).collect()
        });
        self.views().iter().zip(merged).map(|(own, m)| m.as_ref().unwrap_or(own)).collect()
    }

    /// The whole call in one view ([`party_view::whole`]): what a rule that
    /// ties a party's dialogs on different calls reads, where no bind's own
    /// view holds both.
    pub(super) fn whole_call(&self) -> &Judged<'e> {
        self.whole_call.get_or_init(|| {
            Judged::of(self.projections.whole_call.get_or_init(|| {
                built("whole_call");
                let view = party_view::whole(LaneKey::default(), &self.own_views());
                let obs = observation(&view.msgs, None);
                (view, obs)
            }))
        })
    }

    /// Each bind's own view.
    fn own_views(&self) -> Vec<&'e BindView> {
        self.views().iter().map(|v| v.view).collect()
    }

    /// The parties the audit-visible events hold a lane for.
    pub(super) fn recorded(&self) -> &Recorded {
        self.recorded.get_or_init(|| {
            built("recorded");
            Recorded::of(&self.visible, &HashSet::new())
        })
    }

    /// The loss facts of every event: what the explanations read of the
    /// copies the loss model dropped, on arrival or on send.
    pub(super) fn loss_facts(&self) -> &LossFacts {
        self.loss_facts.get_or_init(|| {
            built("loss_facts");
            crate::rfc_audit::loss_facts::of(self.all)
        })
    }

    /// The lanes that relay rather than author.
    pub(super) fn relay_lanes(&self) -> &HashSet<LaneKey> {
        self.relay_lanes.get_or_init(|| {
            built("relay_lanes");
            relay_lanes(&self.visible)
        })
    }

    /// The lanes declared `{Proxy}` only.
    pub(super) fn proxy_only_lanes(&self) -> &HashSet<LaneKey> {
        self.proxy_only_lanes.get_or_init(|| {
            built("proxy_only_lanes");
            crate::rfc_audit::bind_roles_of(&self.visible)
                .into_iter()
                .filter(|(_, roles)| roles.len() == 1 && roles.contains(&UaRole::Proxy))
                .map(|(lane, _)| lane)
                .collect()
        })
    }
}

/// The bind views of `events`, each with its closed observation.
fn project<'s>(
    events: impl IntoIterator<Item = &'s Stamped<SignalingNetworkEvent>>,
) -> Vec<Projected> {
    bind_views(events)
        .into_iter()
        .map(|view| {
            let obs = observation(&view.msgs, Some(&view.bind));
            (view, obs)
        })
        .collect()
}

/// Counts one projection build for the tests that bound them.
fn built(_projection: &'static str) {
    #[cfg(test)]
    crate::rfc_audit::builds::note(_projection);
}
