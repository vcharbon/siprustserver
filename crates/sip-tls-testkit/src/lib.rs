//! A certification authority for tests, made anew in memory by each: no key is
//! ever on disk. Dates are in seconds since 1970 around [`NOW`], the time a test
//! sets its clock to.

use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    CrlIssuingDistributionPoint, CustomExtension, DistinguishedName, DnType, GeneralSubtree, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, NameConstraints, RevokedCertParams, SanType,
    SerialNumber,
};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use time::OffsetDateTime;

pub use rcgen::{CrlScope as Only, ExtendedKeyUsagePurpose as Purpose, KeyUsagePurpose as Usage};

/// 2027-01-01, in seconds since 1970.
pub const NOW: i64 = 1_798_761_600;
pub const DAY: i64 = 86_400;

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).expect("a date")
}

fn next_serial() -> SerialNumber {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    SerialNumber::from(NEXT.fetch_add(1, Ordering::Relaxed))
}

/// What a certificate says.
#[derive(Debug, Clone)]
pub struct Holder {
    pub common_name: String,
    /// The DNS names of its subjectAltName.
    pub names: Vec<String>,
    /// The URIs of its subjectAltName.
    pub uris: Vec<String>,
    /// The dates between which it holds.
    pub dates: (i64, i64),
    /// Its extended key usages; none states none.
    pub purposes: Vec<Purpose>,
    /// It says it is no authority, where most say nothing of it.
    pub denies_authority: bool,
    /// Where it says its authority's revocation lists are.
    pub points: Vec<Point>,
}

/// A distribution point of a certificate (RFC 5280 §4.2.1.13).
#[derive(Debug, Clone, Default)]
pub struct Point {
    pub uri: String,
    /// Its list is of some reasons for revoking alone.
    pub of_some_reasons: bool,
    /// Its list is of another authority than the certificate's.
    pub of_another_issuer: bool,
}

/// `content` under `tag`, 127 bytes at most.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u8::try_from(content.len()).ok().filter(|n| *n < 128).expect("a short one");
    [&[tag, length], content].concat()
}

fn points(points: &[Point]) -> CustomExtension {
    let one = |point: &Point| {
        let uri = der(0x86, point.uri.as_bytes());
        let mut stated = der(0xa0, &der(0xa0, &uri));
        if point.of_some_reasons {
            stated.extend(der(0x81, &[6, 0x40]));
        }
        if point.of_another_issuer {
            stated.extend(der(0xa2, &uri));
        }
        der(0x30, &stated)
    };
    let all: Vec<u8> = points.iter().flat_map(one).collect();
    CustomExtension::from_oid_content(&[2, 5, 29, 31], der(0x30, &all))
}

impl Holder {
    /// Holds `names` for a month around [`NOW`].
    pub fn of(names: &[&str]) -> Self {
        Self {
            common_name: "holder".to_string(),
            names: names.iter().map(|name| name.to_string()).collect(),
            uris: Vec::new(),
            dates: (NOW - 30 * DAY, NOW + 30 * DAY),
            purposes: Vec::new(),
            denies_authority: false,
            points: Vec::new(),
        }
    }

    fn params(&self) -> CertificateParams {
        let mut params = CertificateParams::default();
        let ia5 = |text: &String| text.as_str().try_into().expect("ASCII");
        params.distinguished_name = named(&self.common_name);
        params.subject_alt_names = (self.names.iter().map(|name| SanType::DnsName(ia5(name))))
            .chain(self.uris.iter().map(|uri| SanType::URI(ia5(uri))))
            .collect();
        params.extended_key_usages = self.purposes.clone();
        if self.denies_authority {
            params.is_ca = IsCa::ExplicitNoCa;
        }
        if !self.points.is_empty() {
            params.custom_extensions.push(points(&self.points));
        }
        params.serial_number = Some(next_serial());
        params.not_before = at(self.dates.0);
        params.not_after = at(self.dates.1);
        params
    }
}

fn named(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

/// A certificate with what leads to its authority, and its key.
#[derive(Debug)]
pub struct Issued {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    serial: SerialNumber,
}

/// An authority, a root or one under another.
pub struct TestAuthority {
    issuer: Issuer<'static, KeyPair>,
    certificate: CertificateDer<'static>,
    /// What one it issues is shown with.
    above: Vec<CertificateDer<'static>>,
    serial: SerialNumber,
}

fn authority_params(name: &str) -> CertificateParams {
    let mut params = Holder::of(&[]).params();
    params.distinguished_name = named(name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

fn der_of(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(key.serialize_der()).into()
}

impl TestAuthority {
    /// A root.
    pub fn new(name: &str) -> Self {
        Self::root(authority_params(name))
    }

    /// A root whose certificate lets its key sign for `usage` alone.
    pub fn signing_for(name: &str, usage: Usage) -> Self {
        let mut params = authority_params(name);
        params.key_usages = vec![usage];
        Self::root(params)
    }

    /// It signs lists here whatever its certificate says.
    fn root(mut params: CertificateParams) -> Self {
        let key = KeyPair::generate().expect("a key");
        let certificate = params.self_signed(&key).expect("signs").der().clone();
        let serial = params.serial_number.clone().expect("a serial");
        params.key_usages.push(KeyUsagePurpose::CrlSign);
        Self { issuer: Issuer::new(params, key), certificate, above: Vec::new(), serial }
    }

    /// An authority this one vouches for.
    pub fn subordinate(&self, name: &str) -> Self {
        self.vouching_for(authority_params(name))
    }

    /// An authority this one vouches for, whose certificate says the lists that
    /// may name it are at `point`.
    pub fn subordinate_at(&self, name: &str, point: &str) -> Self {
        let mut params = authority_params(name);
        let point = Point { uri: point.to_string(), ..Point::default() };
        params.custom_extensions.push(points(&[point]));
        self.vouching_for(params)
    }

    /// An authority this one vouches for, limited to the DNS names under
    /// `domain`.
    pub fn subordinate_for(&self, name: &str, domain: &str) -> Self {
        let permitted_subtrees = vec![GeneralSubtree::DnsName(domain.to_string())];
        let mut params = authority_params(name);
        params.name_constraints =
            Some(NameConstraints { permitted_subtrees, excluded_subtrees: Vec::new() });
        self.vouching_for(params)
    }

    fn vouching_for(&self, params: CertificateParams) -> Self {
        let key = KeyPair::generate().expect("a key");
        let certificate = params.signed_by(&key, &self.issuer).expect("signs").der().clone();
        let above = [vec![certificate.clone()], self.above.clone()].concat();
        let serial = params.serial_number.clone().expect("a serial");
        Self { issuer: Issuer::new(params, key), certificate, above, serial }
    }

    pub fn certificate(&self) -> CertificateDer<'static> {
        self.certificate.clone()
    }

    /// This authority vouched for by `other` too, under a certificate of its
    /// own.
    pub fn also_under(&self, other: &Self, name: &str) -> CertificateDer<'static> {
        let params = authority_params(name);
        params.signed_by(self.issuer.key(), &other.issuer).expect("signs").der().clone()
    }

    pub fn issue(&self, holder: &Holder) -> Issued {
        let (params, key) = (holder.params(), KeyPair::generate().expect("a key"));
        let own = params.signed_by(&key, &self.issuer).expect("signs").der().clone();
        let serial = params.serial_number.clone().expect("a serial");
        Issued { chain: [vec![own], self.above.clone()].concat(), key: der_of(&key), serial }
    }

    /// This authority's list of what it revoked, due again at `next`.
    pub fn revoked(
        &self,
        serials: &[Serial<'_>],
        next: i64,
    ) -> CertificateRevocationListDer<'static> {
        self.revoked_at(serials, next, None)
    }

    /// The same, of the certificates that state the distribution point `point`
    /// alone where there is one.
    pub fn revoked_at(
        &self,
        serials: &[Serial<'_>],
        next: i64,
        point: Option<&str>,
    ) -> CertificateRevocationListDer<'static> {
        self.revoked_among(serials, next, point.map(|point| (point, None)))
    }

    /// The same, of the holders or of the authorities `Only` says where it does.
    pub fn revoked_among(
        &self,
        serials: &[Serial<'_>],
        next: i64,
        scope: Option<(&str, Option<Only>)>,
    ) -> CertificateRevocationListDer<'static> {
        let stated = |(point, only): (&str, Option<Only>)| CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint { uris: vec![point.to_string()] },
            scope: only,
        };
        let revoked = |serial: &Serial<'_>| RevokedCertParams {
            serial_number: serial.0.clone(),
            revocation_time: at(NOW - DAY),
            reason_code: None,
            invalidity_date: None,
        };
        let list = CertificateRevocationListParams {
            this_update: at(NOW - 2 * DAY),
            next_update: at(next),
            crl_number: next_serial(),
            issuing_distribution_point: scope.map(stated),
            revoked_certs: serials.iter().map(revoked).collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        };
        list.signed_by(&self.issuer).expect("signs").der().clone()
    }

    pub fn serial(&self) -> Serial<'_> {
        Serial(&self.serial)
    }

    /// This authority as the holder of an ordinary certificate would show it.
    pub fn acting_as_issuer(issued: &Issued, holder: &Holder) -> Self {
        let key = KeyPair::try_from(issued.key.secret_der()).expect("a key");
        let above = issued.chain.clone();
        let certificate = above.first().expect("a certificate").clone();
        let mut params = holder.params();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self { issuer: Issuer::new(params, key), certificate, above, serial: issued.serial.clone() }
    }
}

/// What a revocation list names a certificate by.
#[derive(Debug, Clone, Copy)]
pub struct Serial<'a>(&'a SerialNumber);

impl Issued {
    /// Its holder, who shows `chain`.
    pub fn showing(&self, chain: Vec<CertificateDer<'static>>) -> Self {
        Self { chain, key: self.key.clone_key(), serial: self.serial.clone() }
    }

    pub fn serial(&self) -> Serial<'_> {
        Serial(&self.serial)
    }
}
