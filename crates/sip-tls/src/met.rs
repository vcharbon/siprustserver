//! [`Met`]: who a connection is with, and the judging of it.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use sip_net::stream::{Insecure, PeerCertificate, PeerName};
use tokio::sync::watch;

use crate::crypto::CertificateTime;
use crate::judging::Asked;
use crate::settings::Serving;
use crate::turns::Turn;

/// Who opened a connection, and so how its peer is judged.
#[derive(Clone)]
pub(crate) enum OpenedBy {
    Peer,
    /// This side, for that destination's peer.
    Us(PeerName),
}

/// Who a peer is, and what its certificate states.
pub(crate) type Known = (PeerName, Option<PeerCertificate>);

/// Who a connection is with, as its handshake told.
pub(crate) struct Met {
    pub clock: CertificateTime,
    pub opened_by: OpenedBy,
    pub chain: Vec<CertificateDer<'static>>,
    pub peer: SocketAddr,
}

/// What a judging that asked for revocations came to.
pub(crate) struct Judged {
    /// Where the changes of what the check answers are told, asked before it was;
    /// [`Insecure::Fault`] where that failed.
    pub revocations: Result<Option<watch::Receiver<u64>>, Insecure>,
    pub known: Result<Known, Insecure>,
}

pub(crate) fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// Resolves as what `changes` watches changes; never once nobody is left to change
/// it.
pub(crate) async fn told<T>(changes: Option<&mut watch::Receiver<T>>) {
    let is_told = match changes {
        Some(changes) => changes.changed().await.is_ok(),
        None => false,
    };
    if !is_told {
        std::future::pending::<()>().await;
    }
}

impl Met {
    pub fn judge(&self, serving: &Serving, asked: Asked) -> Result<Known, Insecure> {
        let now = self.clock.now().ok_or(Insecure::Fault)?;
        match &self.opened_by {
            OpenedBy::Peer => serving.client(&self.chain, self.peer, now, asked),
            OpenedBy::Us(to) => {
                let ready = serving.destination(to, self.peer).ok_or(Insecure::Unnamed)?;
                ready.server(&self.chain, now, asked)
            }
        }
    }

    /// The peer judged by the settings `current` tells, its revocation `asked` for.
    /// Where they change meanwhile it is judged by the new ones, and waits for
    /// nothing of the old.
    pub async fn judged(
        self: &Arc<Self>,
        current: &mut watch::Receiver<Arc<Serving>>,
        asked: Asked,
    ) -> Result<Judged, Insecure> {
        loop {
            let serving = current.borrow_and_update().clone();
            tokio::select! {
                biased;
                () = told(Some(current)) => {}
                judged = self.judged_by(serving, asked) => return judged,
            }
        }
    }

    /// The check is asked away from the runtime: long lists take a while to read, and
    /// calls go on. A peer that showed no certificate is in no list.
    async fn judged_by(
        self: &Arc<Self>,
        serving: Arc<Serving>,
        asked: Asked,
    ) -> Result<Judged, Insecure> {
        let Some(turn) = self.turn(&serving, asked).await? else {
            return Ok(Judged { revocations: Ok(None), known: self.judge(&serving, asked) });
        };
        let met = self.clone();
        let judging = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            Judged { revocations: serving.revocations(), known: met.judge(&serving, asked) }
        });
        judging.await.map_err(|_| Insecure::Fault)
    }

    /// The turn this connection waits for: of the first authority that vouches for
    /// it. Who is no peer here is refused before.
    async fn turn(&self, serving: &Serving, asked: Asked) -> Result<Option<Turn>, Insecure> {
        let (_, certificate) = self.judge(serving, Asked::Nothing)?;
        let Some(certificate) = certificate else { return Ok(None) };
        let first = certificate.authorities.first().ok_or(Insecure::Fault)?;
        let turns = serving.turns.get(first).ok_or(Insecure::Fault)?;
        let turn = match asked {
            Asked::Whether => turns.of_a_new_one().await?,
            Asked::IfRevoked | Asked::Nothing => turns.of_an_open_one().await?,
        };
        Ok(Some(turn))
    }
}
