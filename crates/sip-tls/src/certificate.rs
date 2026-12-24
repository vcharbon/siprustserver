//! What is read of a peer's certificate once a chain vouches for it.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, DnsName};
use sip_net::stream::{Insecure, PeerCertificate};
use webpki::EndEntityCert;

use crate::judging::Shown;

/// The most names one certificate may state: a peer is one of a few, and each is
/// compared with every entry of a policy.
const NAMES_MAX: usize = 100;

/// The host of `uri` where it is a SIP URI that names a domain alone (RFC 5922
/// §7.1): `sip:` and a host, no user, port or parameter.
fn domain_of(uri: &str) -> Option<&str> {
    let (scheme, host) = uri.split_once(':')?;
    let names_domain = scheme.eq_ignore_ascii_case("sip") && DnsName::try_from(host).is_ok();
    names_domain.then_some(host)
}

/// The names `certificate` states in its subjectAltName, in small letters, each
/// once, those of its SIP URIs where `sip_uris`. Its common name is never one: it
/// is free text. Refused past [`NAMES_MAX`].
fn names(certificate: &EndEntityCert<'_>, sip_uris: bool) -> Result<Vec<String>, Insecure> {
    let uris = certificate.valid_uri_names().filter(|_| sip_uris);
    let domains = uris.filter_map(domain_of);
    let mut names: Vec<String> = Vec::new();
    for (nth, name) in certificate.valid_dns_names().chain(domains).enumerate() {
        if nth >= NAMES_MAX {
            return Err(Insecure::Unnamed);
        }
        let name = name.to_ascii_lowercase();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// What `der`, which `authorities` vouch for as it is `shown`, states of its
/// holder.
pub(crate) fn facts(
    der: &CertificateDer<'_>,
    shown: &Shown<'_>,
    authorities: Vec<Arc<str>>,
    sip_uris: bool,
) -> Result<PeerCertificate, Insecure> {
    let certificate = &shown.own;
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let fingerprint = digest.as_ref().try_into().map_err(|_| Insecure::Fault)?;
    Ok(PeerCertificate {
        authorities,
        names: names(certificate, sip_uris)?,
        issuer: certificate.issuer().to_vec(),
        serial: certificate.serial().to_vec(),
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::domain_of;

    #[test]
    fn a_sip_uri_names_a_domain_when_it_states_nothing_else() {
        assert_eq!(domain_of("sip:example.com"), Some("example.com"));
        assert_eq!(domain_of("SIP:Example.com"), Some("Example.com"));
        for other in [
            "sip:alice@example.com",
            "sip:example.com:5061",
            "sip:example.com;transport=tls",
            "sips:example.com",
            "https://example.com",
            "sip:",
            "sip:*.example.com",
            "example.com",
        ] {
            assert_eq!(domain_of(other), None, "{other}");
        }
    }
}
