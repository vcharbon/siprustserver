//! The media relay a host gives a worker ([`MediaRelay`]), and the worker's
//! hold on it ([`WorkerRelay`]): the commands its calls hand over go to the
//! port one at a time, in the order handed over, by one task of the worker.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::{AnchorCommand, AnchorPort, NoticeAddress};

/// The media relay a host gives a worker: the port it drives and where the
/// relay sends the notices of the sessions this worker commands.
#[derive(Clone)]
pub struct MediaRelay {
    pub port: Arc<dyn AnchorPort>,
    pub notices: NoticeAddress,
}

impl MediaRelay {
    pub fn new(port: Arc<dyn AnchorPort>, notices: NoticeAddress) -> Self {
        Self { port, notices }
    }
}

/// A worker's media relay: its port, and the channel to the task that sends
/// the port the commands the worker hands over.
pub(crate) struct WorkerRelay {
    port: Arc<dyn AnchorPort>,
    notices: NoticeAddress,
    commands: mpsc::UnboundedSender<AnchorCommand>,
}

impl WorkerRelay {
    /// The worker's hold on `relay`, and the task sending its commands,
    /// which ends once the hold is dropped and every command handed over is
    /// sent.
    pub(crate) fn start(relay: MediaRelay) -> (Self, JoinHandle<()>) {
        let (commands, queue) = mpsc::unbounded_channel();
        let task = observe::spawn_keeping_node(send_each(relay.port.clone(), queue));
        (Self { port: relay.port, notices: relay.notices, commands }, task)
    }

    pub(crate) fn port(&self) -> &dyn AnchorPort {
        self.port.as_ref()
    }

    /// Hand `command` over to be sent after every command handed before
    /// it, a far address stating this worker's notice address; never waits
    /// for the relay. What the relay answers is the port's to count.
    pub(crate) fn hand_over(&self, mut command: AnchorCommand) {
        if let AnchorCommand::Far(far) = &mut command {
            far.notices = Some(self.notices.clone());
        }
        let _ = self.commands.send(command);
    }
}

/// Send `port` each command of `queue`, one at a time, until the queue
/// closes.
async fn send_each(port: Arc<dyn AnchorPort>, mut queue: mpsc::UnboundedReceiver<AnchorCommand>) {
    while let Some(command) = queue.recv().await {
        let _ = port.send(&command).await;
    }
}
