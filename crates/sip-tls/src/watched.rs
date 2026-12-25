//! [`Watched`]: a connection judged again as long as it is open.

use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::{Insecure, PeerName};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::judging::Asked;
use crate::met::{told, Judged, Known, Met, OpenedBy};
use crate::settings::Serving;

/// A connection after its handshake.
#[derive(Clone)]
pub(crate) struct Watched {
    pub met: Arc<Met>,
    pub name: PeerName,
    /// What it was last judged by is the last seen here.
    pub serving: watch::Receiver<Arc<Serving>>,
    pub revocations: Option<watch::Receiver<u64>>,
    /// Its wait before it is judged again as something changed.
    pub wait: Duration,
}

impl Watched {
    /// Resolves once the peer, accepted as the watch began, is accepted no more. Who
    /// it is waits for no list: only its revocation does.
    pub async fn until_unfit(self) {
        tokio::select! {
            () = self.clone().until_another() => {}
            () = self.until_revoked() => {}
        }
    }

    fn is_as_named(&self, known: &Known) -> bool {
        known.0 == self.name
    }

    fn judged_every(&self) -> Duration {
        self.serving.borrow().judged_every
    }

    /// Resolves once its certificate, or the settings, tell of no such peer. Until then the
    /// address of one that connected is known for as long as it stays.
    async fn until_another(mut self) {
        loop {
            let judged_every = self.judged_every();
            tokio::select! {
                () = told(Some(&mut self.serving)) => sleep(self.wait).await,
                () = sleep(judged_every) => {}
            }
            let serving = self.serving.borrow_and_update().clone();
            let judged = self.met.judge(&serving, Asked::Nothing);
            if !judged.is_ok_and(|known| self.is_as_named(&known)) {
                return;
            }
            if matches!(self.met.opened_by, OpenedBy::Peer) {
                serving.proved(self.met.peer.ip(), &self.name);
            }
        }
    }

    /// Resolves once the check tells that it is revoked. A revocation that cannot be
    /// told ends no connection; a check that failed is asked again at the time of
    /// the next judgement.
    async fn until_revoked(mut self) {
        let mut is_owed = false;
        loop {
            let judged_every = self.judged_every();
            tokio::select! {
                () = told(Some(&mut self.serving)) => sleep(self.wait).await,
                () = told(self.revocations.as_mut()) => sleep(self.wait).await,
                () = sleep(judged_every), if is_owed => {}
            }
            let judged = self.met.judged(&mut self.serving, Asked::IfRevoked).await;
            let Ok(Judged { revocations, known }) = judged else { return };
            is_owed = revocations.is_err() || matches!(known, Err(Insecure::Fault));
            if let Ok(revocations) = revocations {
                self.revocations = revocations;
            }
            match known {
                Ok(known) if self.is_as_named(&known) => {}
                Err(Insecure::Fault) => {}
                _ => return,
            }
        }
    }
}
