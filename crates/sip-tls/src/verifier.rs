//! What a listener asks of a peer that connects.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::authority::Authority;
use crate::judging::{Asked, Judging, Shown};
use crate::reason;

/// Requires a chain one of the authorities vouches for. That the peer holds the
/// key is the TLS library's own check of each signature, and revocation is asked
/// about after it.
///
/// It is shared by every connection, so it keeps nothing of one: who a peer is,
/// is read again from its own connection.
pub(crate) struct ClientChain {
    pub authorities: Arc<[Authority]>,
    pub judging: Judging,
    /// Whether a peer that shows no certificate is refused.
    pub mandatory: bool,
}

impl fmt::Debug for ClientChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientChain")
            .field("authorities", &self.authorities)
            .field("mandatory", &self.mandatory)
            .finish_non_exhaustive()
    }
}

impl ClientCertVerifier for ClientChain {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    /// None is hinted: the names of customers' authorities are told to nobody.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let shown = Shown::read(end_entity, intermediates).map_err(reason::to_tls)?;
        self.judging
            .vouching(&self.authorities, &shown, now, Asked::Nothing)
            .map_err(reason::to_tls)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.judging.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.judging.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.judging.algorithms.supported_schemes()
    }
}
