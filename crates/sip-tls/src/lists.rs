//! [`RevocationLists`]: the authorities' revocation lists (RFC 5280 §5), kept in
//! memory and renewed now and then from a source the operator supplies. The TLS
//! library reads them.

use std::collections::HashSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::{CertificateRevocationListDer, UnixTime};
use sip_clock::Clock;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator,
    KeyPurposeIdIter, OwnedCertRevocationList, RevocationCheckDepth, RevocationOptionsBuilder,
    UnknownStatusPolicy,
};
use x509_parser::prelude::{CertificateRevocationList, FromDer};

use crate::crypto::{provider, CertificateTime};
use crate::revocation::{Revocation, RevocationCheck, VerifiedPath};

/// What a source has to give its lists.
const FETCHED_WITHIN: Duration = Duration::from_secs(60);

/// The least time between two askings of a source.
const RETRY_MIN: Duration = Duration::from_secs(1);

/// How far this side's clock may be behind that of an authority, in seconds.
const AHEAD_MAX: i64 = 300;

/// Where the lists of one authority come from: a download by whatever way
/// leads there, a directory. It is asked in the background, never for a
/// connection.
#[async_trait]
pub trait ListSource: Send + Sync {
    /// All the lists that serve now: one for each authority of a path, that at
    /// its end and those under it. One left out goes on as it was given last.
    ///
    /// Whose signature a list bears is known only as a certificate is judged by
    /// it: a forged one makes unknown all it says it covers. It lets nobody in,
    /// yet a source that fetches in clear lets who is on the way refuse peers.
    async fn lists(&self) -> Result<Vec<CertificateRevocationListDer<'static>>, String>;
}

/// Lists that never change.
#[async_trait]
impl ListSource for Vec<CertificateRevocationListDer<'static>> {
    async fn lists(&self) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
        Ok(self.clone())
    }
}

/// When a source is asked again.
#[derive(Debug, Clone, Copy)]
pub struct Renewal {
    /// At the latest this long after it gave lists. Sooner where one of them is
    /// due: once half the time it has left has passed.
    pub every: Duration,
    /// This long after it failed or gave a list that does not serve, and never
    /// sooner. The lists it gave last serve until they are due.
    pub retry: Duration,
}

impl Default for Renewal {
    fn default() -> Self {
        Self { every: Duration::from_secs(86_400), retry: Duration::from_secs(300) }
    }
}

struct List {
    der: CertificateRevocationListDer<'static>,
    read: CertRevocationList<'static>,
    /// When it was issued and when it is due to be renewed, in seconds since 1970.
    issued: i64,
    due: i64,
}

impl List {
    fn read(der: CertificateRevocationListDer<'static>) -> Result<Self, String> {
        let read = OwnedCertRevocationList::from_der(&der).map_err(|e| e.to_string())?;
        let (_, stated) = CertificateRevocationList::from_der(&der).map_err(|e| e.to_string())?;
        let due = stated.next_update().ok_or("a list does not state its next update")?;
        let (issued, due) = (stated.last_update().timestamp(), due.timestamp());
        Ok(Self { read: read.into(), issued, due, der })
    }

    /// Whether both may cover one certificate. The TLS library reads the first
    /// alone.
    fn overlaps(&self, other: &Self) -> bool {
        let scopes =
            (self.read.issuing_distribution_point(), other.read.issuing_distribution_point());
        let apart = matches!(scopes, (Some(one), Some(other)) if one != other);
        self.read.issuer() == other.read.issuer() && !apart
    }
}

/// The lists of one authority.
#[derive(Default)]
struct Held {
    lists: Vec<Arc<List>>,
    /// Whether its source was asked once.
    asked: bool,
}

struct Kept {
    authority: String,
    source: Arc<dyn ListSource>,
    held: watch::Sender<Held>,
}

/// The lists of the authorities it is set for, each asked for revocation; others
/// are not. A certificate no list covers, or whose list is past its next update,
/// is [`Revocation::Unknown`].
pub struct RevocationLists {
    kept: Vec<Kept>,
    renewal: Renewal,
    clock: CertificateTime,
    changes: watch::Sender<u64>,
}

/// A path is judged for its use before its revocation.
struct AnyUse;

impl ExtendedKeyUsageValidator for AnyUse {
    fn validate(&self, _: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

/// The lists that serve after `before` as `given` came, and why some of `given`
/// do not. Each is taken or left by itself, so a list in fault holds back no
/// revocation another tells of; what it would have replaced stays.
fn merged(
    given: Vec<CertificateRevocationListDer<'static>>,
    before: &[Arc<List>],
    now: i64,
) -> (Vec<Arc<List>>, Vec<String>) {
    let (mut taken, mut left): (Vec<Arc<List>>, Vec<String>) = (Vec::new(), Vec::new());
    let mut read = Vec::new();
    for der in given {
        match List::read(der) {
            Ok(list) => read.push(list),
            Err(why) => left.push(why),
        }
    }
    read.sort_by_key(|list| std::cmp::Reverse(list.issued));
    for list in read {
        let why = if list.issued > now.saturating_add(AHEAD_MAX) {
            "it is not issued yet"
        } else if list.due <= now {
            "it is out of date"
        } else if taken.iter().any(|other| list.overlaps(other)) {
            "another given with it covers the same certificates"
        } else if before.iter().any(|old| list.overlaps(old) && list.issued < old.issued) {
            "it is older than the one that serves"
        } else {
            taken.push(Arc::new(list));
            continue;
        };
        left.push(why.to_string());
    }
    let kept = before.iter().filter(|old| !taken.iter().any(|new| new.overlaps(old)));
    let kept: Vec<_> = kept.cloned().collect();
    taken.extend(kept);
    (taken, left)
}

impl RevocationLists {
    /// Keeps the lists of each authority, by its label, from its source, for as
    /// long as the value is held. Until a source first gave some, whom they cover
    /// is unknown ([`asked`](Self::asked)). Call it on a runtime.
    pub fn keep(
        sources: Vec<(String, Arc<dyn ListSource>)>,
        renewal: Renewal,
        clock: Clock,
    ) -> Arc<Self> {
        let kept = sources.into_iter().map(|(authority, source)| Kept {
            authority,
            source,
            held: watch::Sender::default(),
        });
        let lists = Arc::new(Self {
            kept: kept.collect(),
            renewal,
            clock: CertificateTime(clock),
            changes: watch::Sender::new(0),
        });
        for nth in 0..lists.kept.len() {
            tokio::spawn(renewing(Arc::downgrade(&lists), nth));
        }
        lists
    }

    /// Resolves once every source was asked, whatever it gave: a listener that
    /// starts before refuses the peers they cover.
    pub async fn asked(&self) {
        for kept in &self.kept {
            let _ = kept.held.subscribe().wait_for(|held| held.asked).await;
        }
    }

    /// Takes what the source of `kept` gave, and tells how long to leave it.
    fn renewed(
        &self,
        kept: &Kept,
        given: Result<Vec<CertificateRevocationListDer<'static>>, String>,
    ) -> Duration {
        let now = self.clock.now().and_then(|now| i64::try_from(now.as_secs()).ok());
        let before = kept.held.borrow().lists.clone();
        let (lists, left) = match (given, now) {
            (Ok(given), _) if given.is_empty() => (before.clone(), vec!["none is given".into()]),
            (Ok(given), Some(now)) => merged(given, &before, now),
            (Ok(_), None) => (before.clone(), vec!["the clock tells no time".into()]),
            (Err(why), _) => (before.clone(), vec![why]),
        };
        for why in &left {
            tracing::warn!(authority = %kept.authority, %why, "a revocation list is not renewed");
        }
        let ders =
            |lists: &[Arc<List>]| lists.iter().map(|l| l.der.clone()).collect::<HashSet<_>>();
        let is_new = ders(&lists) != ders(&before);
        let next = lists.iter().map(|list| list.due.saturating_sub(now.unwrap_or(0))).min();
        kept.held.send_replace(Held { lists, asked: true });
        if is_new {
            self.changes.send_modify(|nth| *nth = nth.wrapping_add(1));
        }
        let retry = self.renewal.retry.max(RETRY_MIN);
        if !left.is_empty() {
            return retry;
        }
        let half = u64::try_from(next.unwrap_or(0)).unwrap_or(0).checked_div(2).unwrap_or(0);
        Duration::from_secs(half).min(self.renewal.every).max(retry)
    }
}

/// Asks the source `nth` of `lists` again and again, until they are dropped.
async fn renewing(lists: Weak<RevocationLists>, nth: usize) {
    loop {
        let source = lists.upgrade().and_then(|l| l.kept.get(nth).map(|kept| kept.source.clone()));
        let Some(source) = source else { return };
        let asked = tokio::spawn(async move { timeout(FETCHED_WITHIN, source.lists()).await });
        let given = match asked.await {
            Ok(Ok(given)) => given,
            Ok(Err(_)) => Err("their source did not answer in time".to_string()),
            Err(_) => Err("their source failed".to_string()),
        };
        let Some(held) = lists.upgrade() else { return };
        let Some(kept) = held.kept.get(nth) else { return };
        let serves = held.renewed(kept, given);
        drop(held);
        sleep(serves).await;
    }
}

impl RevocationCheck for RevocationLists {
    fn check(&self, authorities: &[&str]) -> Result<(), String> {
        for (nth, kept) in self.kept.iter().enumerate() {
            let label = &kept.authority;
            if !authorities.contains(&label.as_str()) {
                return Err(format!("{label:?} is no authority trusted here"));
            }
            if self.kept.iter().take(nth).any(|other| other.authority == *label) {
                return Err(format!("{label:?} has two sources"));
            }
        }
        Ok(())
    }

    /// The TLS library stops at the first certificate it cannot tell of. Where it
    /// did, it is asked again whether any list, late or not, names one.
    fn status(&self, path: &VerifiedPath<'_>, now: UnixTime) -> Revocation {
        let Some(kept) = self.kept.iter().find(|kept| kept.authority == path.authority) else {
            return Revocation::Clear;
        };
        let lists = kept.held.borrow().lists.clone();
        let lists: Vec<_> = lists.iter().map(|list| &list.read).collect();
        let Some((own, above)) = path.certificates.split_first() else {
            return Revocation::Unknown;
        };
        let Ok(own) = EndEntityCert::try_from(own) else { return Revocation::Unknown };
        let asked = |unknown, expired| {
            let asking = RevocationOptionsBuilder::new(&lists).ok()?;
            let asking = asking.with_depth(RevocationCheckDepth::Chain);
            let asking = asking.with_status_policy(unknown).with_expiration_policy(expired);
            let verdict = own.verify_for_usage(
                provider().signature_verification_algorithms.all,
                std::slice::from_ref(path.anchor),
                above,
                now,
                AnyUse,
                Some(asking.build()),
                None,
            );
            Some(verdict.map(drop))
        };
        let is_revoked =
            |told: Option<Result<(), _>>| matches!(told, Some(Err(webpki::Error::CertRevoked)));
        match asked(UnknownStatusPolicy::Deny, ExpirationPolicy::Enforce) {
            Some(Ok(())) => Revocation::Clear,
            told if is_revoked(told.clone()) => Revocation::Revoked,
            _ if is_revoked(asked(UnknownStatusPolicy::Allow, ExpirationPolicy::Ignore)) => {
                Revocation::Revoked
            }
            _ => Revocation::Unknown,
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}
