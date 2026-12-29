//! The incidents that befall a call's two owners (ADR-0055 §11): what the
//! failover sweep cuts each turn point by, and what a hand-written failover
//! test strikes ([`crate::FailoverHarness::strike`]).

/// What befalls the call's owners at the armed turn point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Incident {
    /// The primary dies; the proxy and the backup see it gone.
    PrimaryKilled,
    /// The primary dies and nobody is told (ADR-0031 case 3): the proxy's
    /// probe reads it dead at its latest verdict
    /// ([`verdict_within`](sip_proxy::health::HealthProbeConfig::verdict_within),
    /// 3.6 s by default), its endpoint reads not ready but stays
    /// in the slice 40 s later, and it leaves the slice only when the evicted
    /// pod is force-deleted, 5 min later. Until then only a message reaching
    /// the backup takes the call over.
    PrimaryKilledUnannounced,
    /// The primary's pod is deleted (ADR-0031 case 2): it dies, the proxy and
    /// the backup see it gone, and it restarts one second later, empty, at a
    /// new address. Once ready it is published again, the proxy reads it
    /// alive, and it reclaims its calls from the backup.
    PrimaryRebooted,
    /// The backup dies; the proxy and the primary see it gone.
    BackupKilled,
    /// The replication between the two owners is cut and the proxy reads the
    /// primary dead while it runs on; nothing heals.
    Split,
    /// A [`Split`](Self::Split) healed one second later.
    SplitHealed,
    /// The replication from the primary to the backup stalls for longer than
    /// the hold's cap, then the primary dies (ADR-0055 §3).
    StalledKilled,
    /// The call's backup refused its replica at its memory ceiling, so the
    /// call has no backup; the primary dies (ADR-0055 §3).
    UnbackedKilled,
    /// The replication between the call's two owners is cut, silently, both
    /// directions, while the proxy reads both alive: no worker is lost and
    /// nothing heals. The backup's copy, stale, lives out its lifetime.
    ReplicationCut,
    /// A [`ReplicationCut`](Self::ReplicationCut) healed one second later:
    /// what the cut held flows in order.
    ReplicationCutHealed,
    /// Two proxy instances serve the front address: the caller's flow reaches
    /// one, which reads both workers alive; every other party's reaches the
    /// other, which reads the live primary dead and tells the backup, whose
    /// replication stream still hears the primary. No worker is lost and
    /// nothing heals.
    ProxiesDisagree,
    /// A [`PrimaryKilledUnannounced`](Self::PrimaryKilledUnannounced) whose process starts
    /// again at once, empty, at the address it held. Nobody reads it dead.
    PrimaryRestarted,
    /// The primary's machine vanishes and nobody is told: what is sent to it is neither
    /// answered nor refused. The probe and the endpoint follow as after a
    /// [`PrimaryKilledUnannounced`](Self::PrimaryKilledUnannounced).
    PrimaryVanished,
    /// The connection between the proxy and the primary is reset, both alive.
    LinkReset,
    /// The primary stops on purpose (ADR-0031 case 1): it serves through its accept window,
    /// drains, exits and leaves the slice.
    PrimaryStopped,
    /// A [`PrimaryStopped`](Self::PrimaryStopped) with no window to wait for: it exits as
    /// soon as its backup holds its calls.
    PrimaryStoppedAtOnce,
    /// Of two proxies that share their addresses, the one that holds the first is killed:
    /// that address is led to the other.
    ProxyKilled,
    /// A [`ProxyKilled`](Self::ProxyKilled) whose machine vanishes: its links stay open and
    /// acknowledge nothing.
    ProxyVanished,
    /// That proxy stops on purpose: its address leaves it, then it exits.
    ProxyStopped,
    /// That address is led to the other proxy, both alive: one that was lost is back and
    /// takes its address again.
    AddressMoved,
    /// An [`AddressMoved`](Self::AddressMoved) whose peers open no other connection: nobody
    /// at the new proxy tells that it holds the address.
    AddressMovedUnnoticed,
}

impl Incident {
    /// Every incident that a call over UDP alone meets, in lane order.
    pub const ALL: [Incident; 11] = [
        Incident::PrimaryKilled,
        Incident::PrimaryKilledUnannounced,
        Incident::PrimaryRebooted,
        Incident::BackupKilled,
        Incident::Split,
        Incident::SplitHealed,
        Incident::StalledKilled,
        Incident::UnbackedKilled,
        Incident::ReplicationCut,
        Incident::ReplicationCutHealed,
        Incident::ProxiesDisagree,
    ];

    /// The incident's name in a cell's name.
    pub fn label(self) -> &'static str {
        match self {
            Incident::PrimaryKilled => "primary-killed",
            Incident::PrimaryKilledUnannounced => "primary-killed-unannounced",
            Incident::PrimaryRebooted => "primary-rebooted",
            Incident::BackupKilled => "backup-killed",
            Incident::Split => "split",
            Incident::SplitHealed => "split-healed",
            Incident::StalledKilled => "stalled-killed",
            Incident::UnbackedKilled => "unbacked-killed",
            Incident::ReplicationCut => "replication-cut",
            Incident::ReplicationCutHealed => "replication-cut-healed",
            Incident::ProxiesDisagree => "proxies-disagree",
            Incident::PrimaryRestarted => "primary-restarted",
            Incident::PrimaryVanished => "primary-vanished",
            Incident::LinkReset => "link-reset",
            Incident::PrimaryStopped => "primary-stopped",
            Incident::PrimaryStoppedAtOnce => "primary-stopped-at-once",
            Incident::ProxyKilled => "proxy-killed",
            Incident::ProxyVanished => "proxy-vanished",
            Incident::ProxyStopped => "proxy-stopped",
            Incident::AddressMoved => "address-moved",
            Incident::AddressMovedUnnoticed => "address-moved-unnoticed",
        }
    }

    /// Whether the incident may lose the call as a non-HA B2BUA loses it
    /// (ADR-0055 §11): every dialog, the caller's included, may be left to its
    /// endpoint's own timers, and every request that reaches a living worker
    /// still draws its final there. A stalled call leaves its primary's
    /// CDR, the one of the node that ends it after, or both, never none; an
    /// unbacked one at most one. Nothing is left on any node or in the limiter
    /// either way.
    pub fn loses_the_call(self) -> bool {
        matches!(self, Incident::StalledKilled | Incident::UnbackedKilled)
    }

    /// Whether the incident kills a node of a backed call outright.
    pub fn kills(self) -> bool {
        self.kills_the_primary() || self == Incident::BackupKilled
    }

    /// Whether the incident kills the primary of a backed call outright: the
    /// incidents that open the rows of a primary's kill.
    pub fn kills_the_primary(self) -> bool {
        matches!(
            self,
            Incident::PrimaryKilled
                | Incident::PrimaryKilledUnannounced
                | Incident::PrimaryRebooted
                | Incident::PrimaryRestarted
                | Incident::PrimaryVanished
        )
    }

    /// Whether the primary stops on purpose: a call its backup holds sees nothing of it (R5).
    pub fn is_planned(self) -> bool {
        matches!(self, Incident::PrimaryStopped | Incident::PrimaryStoppedAtOnce)
    }

    /// Whether the incident befalls one of two proxies, and no worker.
    pub fn strikes_a_proxy(self) -> bool {
        matches!(
            self,
            Incident::ProxyKilled
                | Incident::ProxyVanished
                | Incident::ProxyStopped
                | Incident::AddressMoved
                | Incident::AddressMovedUnnoticed
        )
    }

    /// Whether the incident kills the primary and nobody is told.
    pub fn is_unannounced(self) -> bool {
        matches!(
            self,
            Incident::PrimaryKilledUnannounced
                | Incident::PrimaryRestarted
                | Incident::PrimaryVanished
        )
    }

    /// The CDRs the incident leaves a call before any window widens the count
    /// (ADR-0055 §5): one, or one or two when the primary dies, the dead
    /// primary's and the survivor's.
    pub fn cdrs(self) -> std::ops::RangeInclusive<usize> {
        if self.kills_the_primary() {
            1..=2
        } else {
            1..=1
        }
    }

    /// Whether the incident loses no worker and leaves the proxy reading the
    /// primary alive: the parties of every cell it strikes see what they see
    /// uncut, and the call leaves one CDR (R2 on an incident with no loss,
    /// where no-HA behaviour is the uncut run).
    pub fn spares_the_call(self) -> bool {
        matches!(self, Incident::ReplicationCut | Incident::ReplicationCutHealed)
    }

    /// Whether the incident loses no worker, or one that stops on purpose, and leaves the
    /// caller's proxy reading every other alive. Without HA its calls would go on
    /// untouched, so R2 holds the parties of every cell it strikes, in every
    /// tier, to what they see uncut; a call it strikes before its caller
    /// heard anything is served as an accepted one, never held to failing
    /// fast (R6).
    pub fn loses_no_worker(self) -> bool {
        self.spares_the_call()
            || self.is_planned()
            || self.strikes_a_proxy()
            || matches!(self, Incident::ProxiesDisagree | Incident::LinkReset)
    }

    /// Whether the incident splits the call's two owners, healed or not: its
    /// cells judge leaks, cleanup and the CDR count, never the parties'
    /// verdict (ADR-0055 §11).
    pub fn splits(self) -> bool {
        matches!(self, Incident::Split | Incident::SplitHealed)
    }

    /// Whether the incident is cut at a turn's applied sub-point: a call with
    /// no backup has none, and a stall at it is a kill after the write.
    pub(crate) fn cuts_applied(self) -> bool {
        !self.loses_the_call()
    }
}
