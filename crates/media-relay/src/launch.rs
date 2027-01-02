//! A relay's tasks and the channels between them.

use std::future::Future;
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;

use media_relay_core::{Directory, RelayConfig};
use sip_net::SignalingNetwork;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::control::{Control, OwnerLink, WaysIn};
use crate::handle::{RelayHandle, Unanswered};
use crate::hosting::{self, OwnerKey};
use crate::notice::{NoticeOutlet, RelayNotice};
use crate::owner::Owner;
use crate::owner_task::{Gone, OwnerTask};

#[cfg(test)]
mod owner_tests;
#[cfg(test)]
mod tests;

/// The commands the handles may queue before the control task takes them.
const COMMANDS_MAX: usize = 64;
/// The commands an owner may be sent before it takes them: the control task
/// awaits each one's answer.
const OWNER_COMMANDS_MAX: usize = 1;

/// Start a relay on `net` over `config`, its ports bound at the IPs of the
/// configuration's [`interfaces`](RelayConfig::interfaces), with one media owner. The relay's
/// clock is `tokio::time`; its origin is this call. Returns the handle its
/// commands go through and the channel its notices come out of, each with its
/// session's name and notice address ([`RelayNotice`]). The channel holds a
/// place for the `Gone` of each session held: a controller that listens and
/// reads none is, in the end, refused new sessions
/// ([`AllocateFailure::NoticesUnread`](crate::AllocateFailure::NoticesUnread)).
///
/// Called on a current-thread runtime, which one thread drives for the
/// relay's life, the relay runs there whole and follows its clock. On any
/// other, each media owner has a thread and a runtime of its own, watched by
/// the process's poll watchdog. An owner that does not start, or is gone, or a
/// panic of the control task, ends the relay: its sessions are told [`Gone`](media_relay_core::Notice::Gone),
/// its ports are unbound and its handles answer that it is closed.
pub fn spawn(
    net: Arc<dyn SignalingNetwork>,
    config: RelayConfig,
) -> (RelayHandle, mpsc::Receiver<RelayNotice>) {
    spawn_with_owners(net, config, NonZeroUsize::MIN)
}

/// [`spawn`], its sessions spread over `owners` media owners: a session is
/// with one, by its id, for its life.
pub fn spawn_with_owners(
    net: Arc<dyn SignalingNetwork>,
    config: RelayConfig,
    owners: NonZeroUsize,
) -> (RelayHandle, mpsc::Receiver<RelayNotice>) {
    let Launched { control, handle, notices } = launch(net, config, owners, hosting::start);
    tokio::spawn(shared_loop::run(control.run()));
    (handle, notices)
}

/// A relay whose owners are started, and whose control task is not.
struct Launched {
    control: Control,
    handle: RelayHandle,
    notices: mpsc::Receiver<RelayNotice>,
}

/// An owner's own task, not yet running.
type OwnerRun = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A relay on `net` over `config`, `start` starting the own task of each of
/// its `owners` and answering where the tasks of its ports run.
///
/// The queues are bounded by the ranges. The owners' events have two places for
/// each session held, and for the one a command opens: the control task takes
/// every event before its next command, and two of a holding wait at most.
fn launch(
    net: Arc<dyn SignalingNetwork>,
    config: RelayConfig,
    owners: NonZeroUsize,
    mut start: impl FnMut(OwnerRun) -> io::Result<Handle>,
) -> Launched {
    let events_max = config.pairs().saturating_add(1).saturating_mul(2);
    #[expect(clippy::disallowed_methods, reason = "one place at least")]
    let (events_tx, events) = mpsc::channel(events_max);
    #[expect(clippy::disallowed_methods, reason = "COMMANDS_MAX is not zero")]
    let (handles, commands) = mpsc::channel(COMMANDS_MAX);
    #[expect(clippy::disallowed_methods, reason = "one owner at least")]
    let (gone, owners_gone) = mpsc::channel(owners.get());
    let origin = Instant::now();
    let links = (0..owners.get())
        .map(|index| {
            #[expect(clippy::disallowed_methods, reason = "OWNER_COMMANDS_MAX is not zero")]
            let (commands_tx, commands) = mpsc::channel(OWNER_COMMANDS_MAX);
            let key = OwnerKey::next();
            let owner = Owner::new(config.clone(), origin, events_tx.clone());
            let task = OwnerTask { key, owner, commands, gone: Gone(gone.clone()) };
            let runtime = start(Box::pin(task.run())).unwrap_or_else(|error| {
                tracing::error!(
                    owner = index,
                    owners = owners.get(),
                    %error,
                    "a media owner did not start: the relay ends"
                );
                Handle::current()
            });
            OwnerLink { key, commands: commands_tx, runtime }
        })
        .collect();
    let (outlet, notices) = NoticeOutlet::new(config.pairs());
    let unanswered = Unanswered::default();
    let ways_in = WaysIn { commands, unanswered: unanswered.clone(), events, owners_gone };
    let last = Arc::default();
    let handle = RelayHandle { commands: handles, unanswered, last: Arc::clone(&last), origin };
    let control = Control::new(Directory::new(config), net, ways_in, links, (outlet, last));
    Launched { control, handle, notices }
}
