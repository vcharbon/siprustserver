//! A relay's tasks and the channels between them.

use std::num::NonZeroUsize;
use std::sync::Arc;

use media_relay_core::{Directory, RelayConfig};
use sip_net::SignalingNetwork;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::bound::PORT_TURNS;
use crate::control::{Control, OwnerLink};
use crate::handle::RelayHandle;
use crate::notice::{NoticeOutlet, RelayNotice};
use crate::owner::Owner;

#[cfg(test)]
mod tests;

/// The commands the handles may queue before the control task takes them.
const COMMANDS_MAX: usize = 64;
/// The commands an owner may be sent before it takes them: the control task
/// awaits each one's answer.
const OWNER_COMMANDS_MAX: usize = 1;
/// The ports of a pair.
const PAIR_PORTS: usize = 2;

/// Start a relay on `net` over `config`, its ports bound at the
/// configuration's [`ip`](RelayConfig::ip), with one media owner. The relay's
/// clock is `tokio::time`; its origin is this call. Returns the handle its
/// commands go through and the channel its notices come out of, each with its
/// session's name and notice address ([`RelayNotice`]). The channel holds a
/// place for the `Gone` of each session held: a controller that listens and
/// reads none is, in the end, refused new sessions
/// ([`AllocateFailure::NoticesUnread`](crate::AllocateFailure::NoticesUnread)).
pub fn spawn(
    net: Arc<dyn SignalingNetwork>,
    config: RelayConfig,
) -> (RelayHandle, mpsc::Receiver<RelayNotice>) {
    spawn_with_owners(net, config, NonZeroUsize::MIN)
}

/// [`spawn`], its sessions spread over `owners` media owners, each a task of
/// its own: a session is with one, by its id, for its life.
pub fn spawn_with_owners(
    net: Arc<dyn SignalingNetwork>,
    config: RelayConfig,
    owners: NonZeroUsize,
) -> (RelayHandle, mpsc::Receiver<RelayNotice>) {
    let Tasks { control, owners, handle, notices } = tasks(net, config, owners);
    for mut owner in owners {
        tokio::spawn(shared_loop::run(async move { owner.run().await }));
    }
    tokio::spawn(shared_loop::run(control.run()));
    (handle, notices)
}

/// A relay's tasks, not yet running.
struct Tasks {
    control: Control,
    owners: Vec<Owner>,
    handle: RelayHandle,
    notices: mpsc::Receiver<RelayNotice>,
}

/// The queues are bounded by the range. An owner's arrivals have a place for
/// every turn of every port. The owners' events have two for each session
/// held, and for the one a command opens: the control task takes every event
/// before its next command, and a holding tells two at most.
fn tasks(net: Arc<dyn SignalingNetwork>, config: RelayConfig, owners: NonZeroUsize) -> Tasks {
    let pairs = usize::from(config.pairs());
    let arrivals_max = pairs.saturating_mul(PAIR_PORTS).saturating_mul(PORT_TURNS);
    let events_max = pairs.saturating_add(1).saturating_mul(2);
    #[expect(clippy::disallowed_methods, reason = "one place at least")]
    let (events_tx, events) = mpsc::channel(events_max);
    #[expect(clippy::disallowed_methods, reason = "COMMANDS_MAX is not zero")]
    let (handles, handled) = mpsc::channel(COMMANDS_MAX);
    let origin = Instant::now();
    let (links, owners) = (0..owners.get())
        .map(|_| {
            #[expect(clippy::disallowed_methods, reason = "OWNER_COMMANDS_MAX is not zero")]
            let (commands_tx, commands) = mpsc::channel(OWNER_COMMANDS_MAX);
            #[expect(clippy::disallowed_methods, reason = "a configuration's range holds a pair")]
            let (arrivals_tx, arrivals) = mpsc::channel(arrivals_max);
            let owner = Owner::new(
                config.clone(),
                origin,
                commands,
                arrivals,
                events_tx.clone(),
                handles.downgrade(),
            );
            (OwnerLink { commands: commands_tx, arrivals: arrivals_tx }, owner)
        })
        .unzip();
    let (outlet, notices) = NoticeOutlet::new(config.pairs());
    let control = Control::new(Directory::new(config), net, handled, events, links, outlet);
    Tasks { control, owners, handle: RelayHandle { commands: handles }, notices }
}
