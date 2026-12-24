//! [`Issuer`]: the certificate of an authority, as this side's operator states
//! it, and what it signed.

use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm};
use x509_parser::asn1_rs::{Any, BitString};
use x509_parser::prelude::{FromDer, X509Certificate, X509Version};

/// The certificate of an authority, read whole.
#[derive(Debug, Clone)]
pub(crate) struct Issuer {
    pub der: CertificateDer<'static>,
    /// Its subject, the content of the SEQUENCE alone, as every name here.
    pub name: Vec<u8>,
    pub issued_by: Vec<u8>,
    pub serial: Vec<u8>,
    /// Its SubjectPublicKeyInfo, the content of the SEQUENCE alone, as every key
    /// here.
    pub key: Vec<u8>,
    /// Whether it may sign a revocation list (RFC 5280 §4.2.1.3).
    pub signs_lists: bool,
}

/// The first element of `der`: what it holds, and what follows it.
fn element(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (rest, element) = Any::from_der(der).ok()?;
    Some((element.data, rest))
}

/// The content of `der`, a SubjectPublicKeyInfo: nothing where it does not read,
/// which is no authority's key.
pub(crate) fn key_of(der: &[u8]) -> Vec<u8> {
    element(der).map(|(key, _)| key.to_vec()).unwrap_or_default()
}

/// The first element of `der` with its tag and length, and what follows it.
fn whole(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, rest) = element(der)?;
    Some((der.get(..der.len().checked_sub(rest.len())?)?, rest))
}

/// What is signed in `der`, a certificate or a revocation list, the algorithm it
/// states and its signature (RFC 5280 §4.1.1, §5.1.1).
fn signed(der: &[u8]) -> Option<(&[u8], &[u8], BitString<'_>)> {
    let (fields, _) = element(der)?;
    let (message, rest) = whole(fields)?;
    let (algorithm, rest) = element(rest)?;
    let (_, signature) = BitString::from_der(rest).ok()?;
    Some((message, algorithm, signature))
}

impl Issuer {
    /// Refused unless it reads and is an authority's: one of version 3 says so
    /// (RFC 5280 §4.2.1.9), the holder of any other could issue its neighbour's.
    pub fn read(der: &CertificateDer<'static>) -> Result<Self, String> {
        let (rest, read) = X509Certificate::from_der(der).map_err(|e| e.to_string())?;
        if !rest.is_empty() {
            return Err("more than a certificate is stated".to_string());
        }
        let stated = read.basic_constraints().map_err(|e| e.to_string())?;
        let usage = read.key_usage().map_err(|e| e.to_string())?.map(|usage| usage.value);
        let is_authority = match stated {
            Some(constraints) => constraints.value.ca,
            None => read.version() == X509Version::V1,
        };
        if !is_authority || usage.is_some_and(|usage| !usage.key_cert_sign()) {
            return Err("the certificate is not an authority's".to_string());
        }
        let name = |raw: &[u8]| element(raw).map(|(name, _)| name.to_vec());
        let unread = || "a name does not read".to_string();
        Ok(Self {
            der: der.clone(),
            name: name(read.subject().as_raw()).ok_or_else(unread)?,
            issued_by: name(read.issuer().as_raw()).ok_or_else(unread)?,
            serial: read.raw_serial().to_vec(),
            key: key_of(read.public_key().raw),
            signs_lists: usage.is_none_or(|usage| usage.crl_sign()),
        })
    }

    /// Whether its key signed `der`, a certificate or a revocation list, by one of
    /// `algorithms`; else why not.
    pub fn signed(
        &self,
        der: &[u8],
        algorithms: &[&dyn SignatureVerificationAlgorithm],
    ) -> Result<(), &'static str> {
        let unread = "it does not read";
        let (message, algorithm, signature) = signed(der).ok_or(unread)?;
        let (of_key, key) = element(&self.key).ok_or(unread)?;
        let (_, key) = BitString::from_der(key).map_err(|_| unread)?;
        if signature.unused_bits != 0 || key.unused_bits != 0 {
            return Err(unread);
        }
        let mut why = "it is signed by an algorithm not accepted here";
        for accepted in algorithms {
            let stated = accepted.signature_alg_id().as_ref() == algorithm;
            if !stated || accepted.public_key_alg_id().as_ref() != of_key {
                continue;
            }
            if accepted.verify_signature(&key.data, message, &signature.data).is_ok() {
                return Ok(());
            }
            why = "it is not signed by the authority it names";
        }
        Err(why)
    }
}
