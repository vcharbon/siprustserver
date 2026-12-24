//! [`RevocationLists`]: the authorities' revocation lists (RFC 5280 §5), kept in
//! memory and renewed now and then from a source the operator supplies. The TLS
//! library reads them.

use std::collections::HashSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use sip_clock::Clock;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator,
    KeyPurposeIdIter, OwnedCertRevocationList, RevocationCheckDepth, RevocationOptionsBuilder,
    UnknownStatusPolicy,
};
use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

use crate::authority::Authority;
use crate::crypto::{provider, CertificateTime};
use crate::revocation::{Revocation, RevocationCheck, VerifiedPath};
use crate::settings::SettingsRefused;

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
    /// They may come in clear: each is checked as it arrives.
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
    /// This long after it failed, gave what does not read or is not signed by who
    /// it should, or gave nothing in date; never sooner.
    pub retry: Duration,
}

impl Default for Renewal {
    fn default() -> Self {
        Self { every: Duration::from_secs(86_400), retry: Duration::from_secs(300) }
    }
}

/// An authority whose lists are kept.
pub struct ListedAuthority {
    label: Arc<str>,
    signers: Vec<CertificateDer<'static>>,
    source: Arc<dyn ListSource>,
}

impl ListedAuthority {
    /// `authority`, its lists and those of the authorities under it that
    /// `intermediates` state, as `source` gives them. A list none of these signed
    /// is not taken, so whom an authority not stated issued is
    /// [`Revocation::Unknown`]. Refused where a certificate does not read.
    pub fn new(
        authority: &Authority,
        intermediates: Vec<CertificateDer<'static>>,
        source: Arc<dyn ListSource>,
    ) -> Result<Self, SettingsRefused> {
        let label = authority.label().clone();
        for der in &intermediates {
            X509Certificate::from_der(der).map_err(|e| SettingsRefused::BadAuthority {
                label: label.to_string(),
                why: format!("one under it: {e}"),
            })?;
        }
        let signers = authority.certificates().iter().cloned().chain(intermediates).collect();
        Ok(Self { label, signers, source })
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
    /// The list `der`, signed by one of `signers`.
    fn read(
        der: CertificateRevocationListDer<'static>,
        signers: &[CertificateDer<'static>],
    ) -> Result<Self, String> {
        let read = OwnedCertRevocationList::from_der(&der).map_err(|e| e.to_string())?;
        let (_, stated) = CertificateRevocationList::from_der(&der).map_err(|e| e.to_string())?;
        let signed = |signer: &CertificateDer<'_>| {
            X509Certificate::from_der(signer).is_ok_and(|(_, signer)| {
                signer.subject().as_raw() == stated.issuer().as_raw()
                    && stated.verify_signature(signer.public_key()).is_ok()
            })
        };
        if !signers.iter().any(signed) {
            return Err("it is signed by none of the certificates stated".to_string());
        }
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
    of: ListedAuthority,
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

/// What becomes of the lists a source gave.
struct Merged {
    lists: Vec<Arc<List>>,
    /// Why some do not serve.
    left: Vec<String>,
    /// When the first of those given is due; `None` where one of them is in fault,
    /// or late.
    due: Option<i64>,
}

fn failed(before: &[Arc<List>], why: String) -> Merged {
    Merged { lists: before.to_vec(), left: vec![why], due: None }
}

/// The lists that serve after `before` as `given` came. Each is taken or left by
/// itself, so one in fault holds back no revocation another tells of; what it
/// would have replaced stays. One out of date still tells who was revoked: it
/// serves where none in date does.
fn merged(
    given: Vec<CertificateRevocationListDer<'static>>,
    signers: &[CertificateDer<'static>],
    before: &[Arc<List>],
    now: i64,
) -> Merged {
    let (mut read, mut left) = (Vec::new(), Vec::new());
    for der in given {
        match List::read(der, signers) {
            Ok(list) if list.issued > now.saturating_add(AHEAD_MAX) => {
                left.push("it is not issued yet".to_string());
            }
            Ok(list) => read.push(Arc::new(list)),
            Err(why) => left.push(why),
        }
    }
    let is_faulty = !left.is_empty();
    read.sort_by_key(|list| std::cmp::Reverse((list.due > now, list.issued)));
    let mut lists: Vec<Arc<List>> = Vec::new();
    for list in &read {
        let is_better =
            |held: &Arc<List>| held.issued > list.issued || (held.due > now && list.due <= now);
        if lists.iter().any(|other| list.overlaps(other)) {
            left.push("another given with it covers the same certificates".to_string());
        } else if before.iter().any(|held| list.overlaps(held) && is_better(held)) {
            left.push("the one that serves is newer, or is in date".to_string());
        } else {
            lists.push(list.clone());
        }
    }
    let kept = before.iter().filter(|held| !lists.iter().any(|new| new.overlaps(held)));
    let kept: Vec<_> = kept.cloned().collect();
    lists.extend(kept);
    let current = lists.iter().filter(|held| read.iter().any(|given| given.overlaps(held)));
    let due = current.map(|list| list.due).min().filter(|due| !is_faulty && *due > now);
    Merged { lists, left, due }
}

impl RevocationLists {
    /// Keeps the lists of each of `authorities` for as long as the value is held.
    /// Until a source first gave some, whom they cover is unknown
    /// ([`asked`](Self::asked)). Call it on a runtime.
    pub fn keep(authorities: Vec<ListedAuthority>, renewal: Renewal, clock: Clock) -> Arc<Self> {
        let kept = authorities.into_iter().map(|of| Kept { of, held: watch::Sender::default() });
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
        let merged = match (given, now) {
            (Ok(given), Some(now)) => merged(given, &kept.of.signers, &before, now),
            (Ok(_), None) => failed(&before, "the clock tells no time".to_string()),
            (Err(why), _) => failed(&before, why),
        };
        let Merged { lists, left, due } = merged;
        for why in &left {
            tracing::warn!(authority = %kept.of.label, %why, "a revocation list is not taken");
        }
        let ders =
            |lists: &[Arc<List>]| lists.iter().map(|l| l.der.clone()).collect::<HashSet<_>>();
        let is_new = ders(&lists) != ders(&before);
        kept.held.send_replace(Held { lists, asked: true });
        if is_new {
            self.changes.send_modify(|nth| *nth = nth.wrapping_add(1));
        }
        let retry = self.renewal.retry.max(RETRY_MIN);
        let left = due.zip(now).and_then(|(due, now)| u64::try_from(due.saturating_sub(now)).ok());
        let half = Duration::from_secs(left.unwrap_or(0)).checked_div(2).unwrap_or_default();
        half.min(self.renewal.every).max(retry)
    }
}

/// Asks the source `nth` of `lists` again and again, until they are dropped.
async fn renewing(lists: Weak<RevocationLists>, nth: usize) {
    loop {
        let source =
            lists.upgrade().and_then(|l| l.kept.get(nth).map(|kept| kept.of.source.clone()));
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
            let label = &kept.of.label;
            if !authorities.contains(&&**label) {
                return Err(format!("{label:?} is no authority trusted here"));
            }
            if self.kept.iter().take(nth).any(|other| other.of.label == *label) {
                return Err(format!("{label:?} has two sources"));
            }
        }
        Ok(())
    }

    /// The TLS library stops at the first certificate it cannot tell of. Where it
    /// did, it is asked again whether any list, late or not, names one.
    fn status(&self, path: &VerifiedPath<'_>, now: UnixTime) -> Revocation {
        let Some(kept) = self.kept.iter().find(|kept| &*kept.of.label == path.authority) else {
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
