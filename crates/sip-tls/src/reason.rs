//! Why a connection was not secured, read from what the TLS library reports.

use std::io;
use std::sync::Arc;

use rustls::AlertDescription as Alert;
use rustls::CertificateError as Certificate;
use rustls::Error as Tls;
use rustls::OtherError;
use sip_net::stream::Insecure;

/// The refusal of a chain by the verification of one authority.
pub(crate) fn of_chain(error: &webpki::Error) -> Insecure {
    use webpki::Error;
    match error {
        Error::CertExpired { .. } | Error::CertNotValidYet { .. } => Insecure::Dates,
        error if is_unfinished(error) => Insecure::ChainTooLong,
        _ => Insecure::Untrusted,
    }
}

/// Whether the search for a path stopped at its bounds, some of it not seen.
fn is_unfinished(error: &webpki::Error) -> bool {
    use webpki::Error;
    matches!(
        error,
        Error::MaximumSignatureChecksExceeded
            | Error::MaximumPathBuildCallsExceeded
            | Error::MaximumNameConstraintComparisonsExceeded
    )
}

/// What a verifier here answers the TLS library for `reason`: the alert its peer
/// draws, and what [`of_handshake`] reads back. A revocation that cannot be told
/// is this side's lack of a list: the peer reads no fault of its authority.
pub(crate) fn to_tls(reason: Insecure) -> Tls {
    let error = match reason {
        Insecure::Dates => Certificate::Expired,
        Insecure::Revoked => Certificate::Revoked,
        Insecure::Unnamed => Certificate::NotValidForName,
        Insecure::ChainTooLong | Insecure::RevocationUnknown => {
            Certificate::Other(OtherError(Arc::new(reason)))
        }
        _ => Certificate::UnknownIssuer,
    };
    Tls::InvalidCertificate(error)
}

pub(crate) fn of_certificate(error: &Certificate) -> Insecure {
    match error {
        Certificate::Expired
        | Certificate::ExpiredContext { .. }
        | Certificate::NotValidYet
        | Certificate::NotValidYetContext { .. } => Insecure::Dates,
        Certificate::Revoked => Insecure::Revoked,
        Certificate::UnknownRevocationStatus
        | Certificate::ExpiredRevocationList
        | Certificate::ExpiredRevocationListContext { .. } => Insecure::RevocationUnknown,
        Certificate::NotValidForName | Certificate::NotValidForNameContext { .. } => {
            Insecure::Unnamed
        }
        Certificate::BadSignature => Insecure::KeyNotProven,
        Certificate::Other(OtherError(why)) => {
            why.downcast_ref().copied().unwrap_or(Insecure::Untrusted)
        }
        _ => Insecure::Untrusted,
    }
}

/// What the TLS library reports `error` for.
pub(crate) fn of_tls(error: &Tls) -> Insecure {
    match error {
        Tls::NoCertificatesPresented => Insecure::NoCertificate,
        Tls::InvalidCertificate(why) => of_certificate(why),
        Tls::InvalidCertRevocationList(_) => Insecure::RevocationUnknown,
        Tls::AlertReceived(_) => Insecure::RefusedByPeer,
        Tls::General(_)
        | Tls::Other(_)
        | Tls::EncryptError
        | Tls::FailedToGetCurrentTime
        | Tls::FailedToGetRandomBytes
        | Tls::InconsistentKeys(_)
        | Tls::HandshakeNotComplete
        | Tls::BadMaxFragmentSize => Insecure::Fault,
        _ => Insecure::Protocol,
    }
}

/// The reason a handshake failed with `error`: the network's where the TLS
/// library gave none.
pub(crate) fn of_handshake(error: &io::Error) -> Insecure {
    let tls = error.get_ref().and_then(|inner| inner.downcast_ref::<Tls>());
    tls.map_or(Insecure::Broken, of_tls)
}

/// Whether `error`, met on an open connection, is the peer's judgement of this
/// side's certificate or access: any other alert may come from a peer that read
/// what it was sent.
pub(crate) fn is_refusal(error: &io::Error) -> bool {
    let tls = error.get_ref().and_then(|inner| inner.downcast_ref::<Tls>());
    let Some(Tls::AlertReceived(alert)) = tls else { return false };
    matches!(
        alert,
        Alert::HandshakeFailure
            | Alert::NoCertificate
            | Alert::BadCertificate
            | Alert::UnsupportedCertificate
            | Alert::CertificateRevoked
            | Alert::CertificateExpired
            | Alert::CertificateUnknown
            | Alert::UnknownCA
            | Alert::AccessDenied
            | Alert::DecryptError
            | Alert::CertificateRequired
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_cut_short_is_no_verdict_on_its_authority() {
        let cut_short = webpki::Error::MaximumPathBuildCallsExceeded;
        assert_eq!(of_chain(&cut_short), Insecure::ChainTooLong);
        assert_eq!(of_chain(&webpki::Error::UnknownIssuer), Insecure::Untrusted);
    }

    #[test]
    fn an_alert_that_judges_no_certificate_is_no_refusal() {
        let received = |alert| io::Error::other(Tls::AlertReceived(alert));
        for refusal in [Alert::UnknownCA, Alert::CertificateRequired, Alert::AccessDenied] {
            assert!(is_refusal(&received(refusal)), "{refusal:?}");
        }
        for other in [Alert::InternalError, Alert::UserCanceled, Alert::BadRecordMac] {
            assert!(!is_refusal(&received(other)), "{other:?}");
        }
        assert!(!is_refusal(&io::ErrorKind::ConnectionReset.into()));
    }
}
