//! The revocation lists of the authorities (RFC 5280 §5), checked as they are
//! loaded, and what they tell of a certificate.
//!
//! The TLS library reads of several lists the first that may cover a
//! certificate, so it is given none: every list is read here.

use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, SignatureVerificationAlgorithm, UnixTime,
};
use webpki::{Cert, CertRevocationList, OwnedCertRevocationList};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

use crate::issuer::Issuer;

/// Which of its issuer's certificates a list is for (RFC 5280 §5.2.5).
struct Scope {
    /// Those that state one of these distribution points.
    points: Vec<String>,
    users_only: bool,
    authorities_only: bool,
}

/// A list signed by an authority known here.
pub(crate) struct List {
    issuer: Vec<u8>,
    /// The keys of that authority: it may issue under several, one after the
    /// other, and sign its lists with the last.
    keys: Vec<Vec<u8>>,
    read: CertRevocationList<'static>,
    /// `None`: for all of them.
    scope: Option<Scope>,
    /// When it is due to be renewed, in seconds since 1970.
    due: i64,
}

/// A certificate of a verified path, below the one that issued it.
pub(crate) struct Below<'a> {
    pub certificate: &'a Cert<'a>,
    /// The key of who issued it, as [`Issuer::key`].
    pub issued_with: &'a [u8],
    pub is_authority: bool,
}

/// What lists tell of a certificate, the worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Told {
    Clear,
    /// No list in date covers it, or one that may be another issuer's names it.
    Unknown,
    Revoked,
}

/// The URIs of the point `name`; those it states otherwise are not compared.
fn uris(name: &DistributionPointName<'_>) -> Vec<String> {
    let DistributionPointName::FullName(names) = name else { return Vec::new() };
    let uri = |name: &GeneralName<'_>| match name {
        GeneralName::URI(uri) => Some(uri.to_string()),
        _ => None,
    };
    names.iter().filter_map(uri).collect()
}

/// The points `certificate` states whose list is of its own issuer and for every
/// reason (RFC 5280 §4.2.1.13).
fn points_of(certificate: &Cert<'_>) -> Vec<String> {
    let der = certificate.der();
    let Ok((_, read)) = X509Certificate::from_der(&der) else { return Vec::new() };
    let mut stated = Vec::new();
    for extension in read.extensions() {
        let ParsedExtension::CRLDistributionPoints(points) = extension.parsed_extension() else {
            continue;
        };
        let plain = points.iter().filter(|p| p.reasons.is_none() && p.crl_issuer.is_none());
        stated.extend(plain.filter_map(|p| p.distribution_point.as_ref()).flat_map(uris));
    }
    stated
}

impl Scope {
    /// The scope `list` states, if it states any; else why it does not serve.
    fn of(list: &CertificateRevocationList<'_>) -> Result<Option<Self>, String> {
        for extension in list.extensions() {
            let point = match extension.parsed_extension() {
                ParsedExtension::IssuingDistributionPoint(point) => point,
                ParsedExtension::ParseError { .. } => {
                    return Err("one of its extensions does not read".to_string())
                }
                _ => continue,
            };
            let partial = point.indirect_crl
                || point.only_contains_attribute_certs
                || point.only_some_reasons.is_some();
            let points = point.distribution_point.as_ref().map(uris).unwrap_or_default();
            if partial || points.is_empty() {
                return Err("which certificates it is for is not known here".to_string());
            }
            return Ok(Some(Self {
                points,
                users_only: point.only_contains_user_certs,
                authorities_only: point.only_contains_ca_certs,
            }));
        }
        Ok(None)
    }

    fn covers(&self, below: &Below<'_>) -> bool {
        let excluded = if below.is_authority { self.users_only } else { self.authorities_only };
        !excluded && points_of(below.certificate).iter().any(|point| self.points.contains(point))
    }
}

impl List {
    /// Reads `der`, which one of `known` signed; else why it does not serve.
    pub fn read(
        der: &CertificateRevocationListDer<'_>,
        known: &[Issuer],
        algorithms: &[&dyn SignatureVerificationAlgorithm],
    ) -> Result<Self, String> {
        let read = OwnedCertRevocationList::from_der(der).map_err(|e| e.to_string())?;
        let read = CertRevocationList::from(read);
        let (_, stated) = CertificateRevocationList::from_der(der).map_err(|e| e.to_string())?;
        let named = || known.iter().filter(|issuer| issuer.name == read.issuer());
        let mut why = "the authority that issued it is not stated, or signs no list";
        let mut is_signed = false;
        for issuer in named().filter(|issuer| issuer.signs_lists) {
            match issuer.signed(der, algorithms) {
                Ok(()) => is_signed = true,
                Err(reason) => why = reason,
            }
        }
        if !is_signed {
            return Err(why.to_string());
        }
        let due = stated.next_update().ok_or("it does not state its next update")?;
        Ok(Self {
            issuer: read.issuer().to_vec(),
            keys: named().map(|issuer| issuer.key.clone()).collect(),
            scope: Scope::of(&stated)?,
            due: due.timestamp(),
            read,
        })
    }

    /// Whether it should have been renewed before `now`.
    pub fn is_late(&self, now: UnixTime) -> bool {
        i64::try_from(now.as_secs()).map_or(true, |now| self.due < now)
    }

    /// Whether it names the certificate `serial`. A serial that cannot be looked
    /// up is taken for named.
    fn names(&self, serial: &[u8]) -> bool {
        self.read.find_serial(serial).map_or(true, |found| found.is_some())
    }

    /// Whether it revokes the certificate of an authority, `issuer`.
    pub fn revokes(
        &self,
        issuer: &Issuer,
        known: &[Issuer],
        algorithms: &[&dyn SignatureVerificationAlgorithm],
    ) -> bool {
        let signed =
            |by: &Issuer| self.keys.contains(&by.key) && by.signed(&issuer.der, algorithms).is_ok();
        issuer.issued_by == self.issuer && self.names(&issuer.serial) && known.iter().any(signed)
    }

    /// What it tells of `below` by the serial it names, whatever its scope and
    /// date: a revocation is never taken back.
    pub fn tells(&self, below: &Below<'_>) -> Told {
        if self.issuer != below.certificate.issuer() || !self.names(below.certificate.serial()) {
            Told::Clear
        } else if self.is_of(below) {
            Told::Revoked
        } else {
            Told::Unknown
        }
    }

    fn is_of(&self, below: &Below<'_>) -> bool {
        let same_key = self.keys.iter().any(|key| key == below.issued_with);
        same_key && self.issuer == below.certificate.issuer()
    }

    /// Whether it would name `below` were it revoked.
    pub fn covers(&self, below: &Below<'_>) -> bool {
        self.is_of(below) && self.scope.as_ref().is_none_or(|scope| scope.covers(below))
    }
}

/// The certificates of `under`, each issued by one of `known` or of those before
/// it, added to `known`; else why they do not serve.
pub(crate) fn with_issuers(
    mut known: Vec<Issuer>,
    under: &[CertificateDer<'static>],
    algorithms: &[&dyn SignatureVerificationAlgorithm],
) -> Result<Vec<Issuer>, String> {
    let mut waiting = under.iter().map(Issuer::read).collect::<Result<Vec<_>, _>>()?;
    while !waiting.is_empty() {
        let issued = |issuer: &Issuer| {
            let above = known.iter().filter(|above| above.name == issuer.issued_by);
            above.clone().any(|above| above.signed(&issuer.der, algorithms).is_ok())
        };
        let (found, left): (Vec<_>, Vec<_>) = waiting.into_iter().partition(issued);
        if found.is_empty() {
            return Err("an issuer of its lists is not under it".to_string());
        }
        known.extend(found);
        waiting = left;
    }
    Ok(known)
}
