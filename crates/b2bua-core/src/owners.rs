//! [`Owners`]: who holds the call, as the shell states it for one turn
//! (ADR-0052 §2). The call record holds none of it (ADR-0055 §11): the turn
//! reads it as a plain input.

use call::{Leg, RelayOwner};

/// The owners of the call a turn runs on, as the shell read them at the
/// turn's start. The default names no node and no other owner.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Owners {
    /// This node, as a request record names the node that relayed it.
    pub this: RelayOwner,
    /// The owner of the call other than this node, stated on every Via the
    /// turn emits; `None` for a call with one owner.
    pub other: Option<String>,
    /// The call's primary, this node or the other owner, stated on a leg's
    /// dialog-creating request (ADR-0055 §8); `None` for a call with one
    /// owner.
    pub primary: Option<String>,
    /// The call's backup, stated beside its primary on a leg's
    /// dialog-creating request; `None` for a call with one owner.
    pub backup: Option<String>,
    /// Whether another owner served the call, so its record may lack what
    /// that owner sent (ADR-0055 §4).
    pub copy_served: bool,
    /// When this node's process started, epoch ms: an orchestrator may restart
    /// it under the identity [`this`](Self::this) states.
    pub started_at_ms: i64,
}

impl Owners {
    /// Whether another process than this node's dialled `leg`, as the record of
    /// its INVITE says: what its callee answered may have gone there. `false`
    /// on a leg this stack did not dial.
    pub fn dialled_elsewhere(&self, leg: &Leg) -> bool {
        let earlier = leg.outbound_invite().is_some_and(|i| i.sent_at_ms < self.started_at_ms);
        earlier || leg.dialled_invite().is_some_and(|r| r.relayed_by != self.this)
    }

    /// No node and no other owner, for a turn no shell states owners for.
    pub fn none() -> &'static Owners {
        static NONE: Owners = Owners {
            this: RelayOwner { ordinal: String::new(), identity: String::new() },
            other: None,
            primary: None,
            backup: None,
            copy_served: false,
            started_at_ms: 0,
        };
        &NONE
    }
}
