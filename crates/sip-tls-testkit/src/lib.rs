//! A certification authority for tests, made anew in memory by each: no key is
//! ever on disk. Dates are in seconds since 1970 around [`NOW`], the time a test
//! sets its clock to.

use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    CrlIssuingDistributionPoint, CrlScope, DistinguishedName, DnType, GeneralSubtree, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, NameConstraints, RevokedCertParams, SanType,
    SerialNumber, SigningKey,
};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use time::OffsetDateTime;

pub mod der;
mod names;

use der::{element, parts};

pub use names::{Behaves, MemoryNames};
pub use rcgen::{ExtendedKeyUsagePurpose as Purpose, KeyUsagePurpose as Usage};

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
    /// Where it says the lists that may revoke it are; none states none.
    pub points: Vec<String>,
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
        params.crl_distribution_points = self.points.iter().map(|uri| point(uri)).collect();
        if self.denies_authority {
            params.is_ca = IsCa::ExplicitNoCa;
        }
        params.serial_number = Some(next_serial());
        params.not_before = at(self.dates.0);
        params.not_after = at(self.dates.1);
        params
    }
}

fn point(uri: &str) -> CrlDistributionPoint {
    CrlDistributionPoint { uris: vec![uri.to_string()] }
}

/// Whom a list may revoke, among those its authority issued.
#[derive(Debug, Clone, Copy)]
pub enum Covers {
    All,
    /// Those who state this point, or none.
    Point(&'static str),
    /// The authorities among them, by the list at this point.
    Authorities(&'static str),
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

    /// An authority this one vouches for, limited to the DNS names under
    /// `domain`.
    pub fn subordinate_for(&self, name: &str, domain: &str) -> Self {
        let permitted_subtrees = vec![GeneralSubtree::DnsName(domain.to_string())];
        let mut params = authority_params(name);
        params.name_constraints =
            Some(NameConstraints { permitted_subtrees, excluded_subtrees: Vec::new() });
        self.vouching_for(params)
    }

    /// An authority this one vouches for, whose certificate states `purposes`.
    pub fn subordinate_stating(&self, name: &str, purposes: &[Purpose]) -> Self {
        let mut params = authority_params(name);
        params.extended_key_usages = purposes.to_vec();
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

    /// [`certificate`](Self::certificate) in PEM (RFC 7468).
    pub fn certificate_pem(&self) -> String {
        pem("CERTIFICATE", &self.certificate)
    }

    /// This authority vouched for by `other` too, under a certificate of its
    /// own.
    pub fn also_under(&self, other: &Self, name: &str) -> CertificateDer<'static> {
        let params = authority_params(name);
        params.signed_by(self.issuer.key(), &other.issuer).expect("signs").der().clone()
    }

    /// `other` vouched for by this authority, between `dates`.
    pub fn also_vouching(
        &self,
        other: &Self,
        name: &str,
        dates: (i64, i64),
    ) -> CertificateDer<'static> {
        let mut params = authority_params(name);
        (params.not_before, params.not_after) = (at(dates.0), at(dates.1));
        params.signed_by(other.issuer.key(), &self.issuer).expect("signs").der().clone()
    }

    /// The certificate of this root made again, for the same name and key.
    pub fn certified_again(&self, name: &str) -> CertificateDer<'static> {
        authority_params(name).self_signed(self.issuer.key()).expect("signs").der().clone()
    }

    /// `der`, a certificate or a revocation list, the fields it signs changed by
    /// `change` and signed again by this authority.
    pub fn rewriting(&self, der: &[u8], change: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
        let [signed, algorithm, _] = &parts(der)[..] else { panic!("three elements") };
        let mut fields = parts(signed);
        change(&mut fields);
        let signed = element(0x30, &fields.concat());
        let signature = self.issuer.key().sign(&signed).expect("signs");
        let signature = element(0x03, &[vec![0], signature].concat());
        element(0x30, &[signed, algorithm.clone(), signature].concat())
    }

    /// `list` signed as it is, but stating that it is signed by the algorithm of the
    /// `identifier`, its elements.
    pub fn misstating(&self, list: &[u8], identifier: &[u8]) -> Vec<u8> {
        let [signed, _, _] = &parts(list)[..] else { panic!("three elements") };
        let stated = element(0x30, identifier);
        let mut fields = parts(signed);
        fields[1] = stated.clone();
        let signed = element(0x30, &fields.concat());
        let signature = self.issuer.key().sign(&signed).expect("signs");
        let signature = element(0x03, &[vec![0], signature].concat());
        element(0x30, &[signed, stated, signature].concat())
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
        self.issued_at(serials, NOW - 2 * DAY, next)
    }

    /// The same, issued at `from`.
    pub fn issued_at(
        &self,
        serials: &[Serial<'_>],
        from: i64,
        next: i64,
    ) -> CertificateRevocationListDer<'static> {
        self.listing(serials, (from, next), Covers::All)
    }

    /// The same, a list that covers no more than `covers`.
    pub fn listing(
        &self,
        serials: &[Serial<'_>],
        (from, next): (i64, i64),
        covers: Covers,
    ) -> CertificateRevocationListDer<'static> {
        let revoked = |serial: &Serial<'_>| RevokedCertParams {
            serial_number: serial.0.clone(),
            revocation_time: at(NOW - DAY),
            reason_code: None,
            invalidity_date: None,
        };
        let list = CertificateRevocationListParams {
            this_update: at(from),
            next_update: at(next),
            crl_number: next_serial(),
            issuing_distribution_point: match covers {
                Covers::All => None,
                Covers::Point(uri) => Some(CrlIssuingDistributionPoint {
                    distribution_point: point(uri),
                    scope: None,
                }),
                Covers::Authorities(uri) => Some(CrlIssuingDistributionPoint {
                    distribution_point: point(uri),
                    scope: Some(CrlScope::CaCertsOnly),
                }),
            },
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

/// `der` in PEM (RFC 7468 §3), labelled `label`.
fn pem(label: &str, der: &[u8]) -> String {
    let text = BASE64.encode(der);
    let lines = text.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).expect("ASCII"));
    let body: String = lines.flat_map(|line| [line, "\n"]).collect();
    format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n")
}

impl Issued {
    /// The chain in PEM, its holder's certificate first.
    pub fn chain_pem(&self) -> String {
        self.chain.iter().map(|certificate| pem("CERTIFICATE", certificate)).collect()
    }

    /// The key in PEM.
    pub fn key_pem(&self) -> String {
        pem("PRIVATE KEY", self.key.secret_der())
    }

    /// Its holder, who shows `chain`.
    pub fn showing(&self, chain: Vec<CertificateDer<'static>>) -> Self {
        Self { chain, key: self.key.clone_key(), serial: self.serial.clone() }
    }

    pub fn serial(&self) -> Serial<'_> {
        Serial(&self.serial)
    }
}
