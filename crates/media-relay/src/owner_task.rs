//! An owner's own task: it takes the control task's commands and raises the
//! notices due. The tasks of its ports run beside it, on its thread.

use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::hosting::OwnerKey;
use crate::owner::{Owner, OwnerCommand};
use crate::port::{send, Departure};

/// Tells the control task, as it drops, that an owner is gone.
pub(crate) struct Gone(pub(crate) mpsc::Sender<()>);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = self.0.try_send(());
    }
}

/// An owner to run.
pub(crate) struct OwnerTask {
    pub(crate) key: OwnerKey,
    pub(crate) owner: Owner,
    pub(crate) commands: mpsc::Receiver<OwnerCommand>,
    pub(crate) gone: Gone,
}

impl OwnerTask {
    /// Hold the owner on this thread, and serve commands, then due notices,
    /// until told to end or the control task is gone. The timer is one sleep
    /// re-aimed at the sessions' next deadline.
    pub(crate) async fn run(self) {
        let OwnerTask { key, owner, mut commands, gone: _gone } = self;
        let holding = key.hold(owner);
        let timer = tokio::time::sleep_until(Instant::now());
        tokio::pin!(timer);
        let mut armed: Option<Instant> = None;
        while let Some(deadline) = key.with(|owner| owner.next_deadline()) {
            if deadline != armed {
                armed = deadline;
                if let Some(at) = deadline {
                    timer.as_mut().reset(at);
                }
            }
            let mut departures = Vec::new();
            tokio::select! {
                biased;
                command = commands.recv() => match command {
                    Some(OwnerCommand::End { reply }) => {
                        drop(holding);
                        let _ = reply.send(());
                        return;
                    }
                    Some(command) => {
                        key.with(|owner| apply(owner, command, &mut departures));
                    }
                    None => return,
                },
                () = &mut timer, if armed.is_some() => {
                    armed = None;
                    key.with(|owner| owner.raise_due(&mut departures));
                }
            }
            for departure in departures {
                send(key, departure).await;
            }
        }
    }
}

/// Apply `command` and answer it; [`OwnerCommand::End`] is the task's own.
fn apply(owner: &mut Owner, command: OwnerCommand, departures: &mut Vec<Departure>) {
    match command {
        OwnerCommand::Open { opening, reply } => {
            let _ = reply.send(owner.open(opening));
        }
        OwnerCommand::ExpectFar { session, side, far, reply } => {
            let _ = reply.send(owner.expect_far(session, side, far, departures));
        }
        OwnerCommand::Close { session, reply } => {
            let _ = reply.send(owner.close(session));
        }
        OwnerCommand::Query { session, reply } => {
            let _ = reply.send(owner.query(session));
        }
        OwnerCommand::Counts { reply } => {
            let _ = reply.send(owner.counts());
        }
        OwnerCommand::End { .. } => {}
    }
}
