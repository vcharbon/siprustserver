//! The connections this side opens: one place of the peer after the other, all
//! within one time.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::connection::Held;
use super::counters::bump;
use super::endpoint::Shared;
use super::limits::from_now;
use super::secure::{Ends, Insecure};
use super::table::Connection;
use crate::traffic::{DialResult, OpenedBy};

/// Gives up a connection being opened once dropped, unless it opened.
struct Dialling<'a> {
    shared: &'a Shared,
    connection: Arc<Connection>,
    is_open: bool,
}

impl Drop for Dialling<'_> {
    fn drop(&mut self) {
        if !self.is_open {
            self.shared.give_up(&self.connection);
        }
    }
}

impl Shared {
    /// Opens `connection`, at its address or else at the first of `others` that
    /// takes it, and serves it. What waits on it waits until then, or goes on a
    /// connection its peer has open as the address fails. A place with others after
    /// it has half of the time left, so that one that never answers hides none.
    pub async fn dial(&self, connection: Arc<Connection>, others: Vec<SocketAddr>) {
        let mut dialling = Dialling { shared: self, connection, is_open: false };
        let deadline = self.limits.secured_by();
        let mut others = others.into_iter();
        let held = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let kept_for_others = if others.len() == 0 { Duration::ZERO } else { left / 2 };
            let by = deadline.checked_sub(kept_for_others).unwrap_or(deadline);
            let opened = self.opened(&dialling.connection, by).await;
            let result = opened.as_ref().map_or_else(|failed| *failed, |_| DialResult::Opened);
            self.traffic.of(dialling.connection.meant_for.as_ref()).dialled(result);
            if let Ok(held) = opened {
                break held;
            }
            bump(&self.tally.dial_failures);
            if self.handed_over(&dialling.connection) {
                return;
            }
            let next = others.next().filter(|_| Instant::now() < deadline);
            let Some(next) = next else { return };
            dialling.connection = self.table.moved(&dialling.connection, next);
        };
        dialling.is_open = true;
        let connection = dialling.connection.clone();
        bump(&self.tally.dialled);
        if held.peer.is_some() {
            connection.outbox.keep_until_heard();
        }
        self.run(&connection, held, OpenedBy::ThisSide).await;
    }

    /// Whether the peer of `connection`, which did not open, has an open one: what
    /// waited goes there, as far as there is room.
    fn handed_over(&self, connection: &Connection) -> bool {
        let who = connection.id.peer();
        let Some(open) = who.and_then(|who| self.table.open_of(who, |_| true)) else {
            return false;
        };
        connection.outbox.finish();
        for message in connection.outbox.take_waiting() {
            if let Err(message) = open.outbox.push_within(message) {
                self.lose(message, connection);
            }
        }
        true
    }

    /// The bytes of `connection`, opened to its peer and secured as that peer's
    /// where the listener secures connections, by `deadline`; or why not.
    async fn opened(&self, connection: &Connection, deadline: Instant) -> Result<Held, DialResult> {
        let place =
            self.securing.as_ref().map(|_| self.securings_dialled.clone().try_acquire_owned());
        let place =
            place.transpose().map_err(|_| self.insecure_dialled(connection, Insecure::Crowded))?;
        let connected_by = deadline.min(from_now(self.limits.connect_within));
        let opening = self.streams.connect(self.local, connection.peer);
        let opening = tokio::time::timeout_at(connected_by, opening).await;
        let Ok(Ok(stream)) = opening else { return Err(DialResult::NotConnected) };
        let Some(securing) = self.securing.clone() else { return Ok(Held::plain(stream)) };
        let nobody = DialResult::Insecure(Insecure::Unnamed);
        let to = connection.meant_for.clone().ok_or(nobody)?;
        let ends = Ends { local: self.local, peer: connection.peer };
        let securing = async move {
            let _place = place;
            securing.connect(stream, ends, &to).await
        };
        let secured = self.secured(deadline, securing);
        let refused = match secured.await {
            Ok(secured) if Some(self.peers.of(&secured.peer.name)) == connection.id.peer() => {
                return Ok(Held::secured(secured));
            }
            Ok(_) => Insecure::Unnamed,
            Err(reason) => reason,
        };
        Err(self.insecure_dialled(connection, refused))
    }

    /// Counts and tells that `connection` was not secured, for `reason`.
    fn insecure_dialled(&self, connection: &Connection, reason: Insecure) -> DialResult {
        self.tally.insecure_dialled(reason);
        tracing::warn!(peer = %connection.peer, %reason, "a connection to a peer was not secured");
        DialResult::Insecure(reason)
    }
}
