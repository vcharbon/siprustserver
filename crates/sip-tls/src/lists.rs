//! The revocation lists an operator gives an authority, checked as they are
//! loaded: what one says of a peer is judged with the chain.

use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

/// The extension that states which certificates a list is for (RFC 5280 §5.2.5).
const SCOPE: &str = "2.5.29.28";

/// Whose list it is, and for which certificates.
type Scope = (Vec<u8>, Option<Vec<u8>>);

fn scope_of(list: &CertificateRevocationList<'_>) -> Scope {
    let scope = list.extensions().iter().find(|e| e.oid.to_id_string() == SCOPE);
    (list.issuer().as_raw().to_vec(), scope.map(|e| e.value.to_vec()))
}

/// Whether `list` is signed by the one of `certificates` it names; so held when
/// it names none, being that of an authority under them.
fn is_signed(list: &CertificateRevocationList<'_>, certificates: &[X509Certificate<'_>]) -> bool {
    let issuer = list.issuer().as_raw();
    let mut named = certificates.iter().filter(|c| c.subject().as_raw() == issuer).peekable();
    named.peek().is_none() || named.any(|c| list.verify_signature(c.public_key()).is_ok())
}

/// When each of `lists`, of the authority of `certificates`, is due to be
/// renewed; else why they do not serve.
pub(crate) fn check(
    certificates: &[CertificateDer<'_>],
    lists: &[CertificateRevocationListDer<'_>],
) -> Result<Vec<i64>, String> {
    let own = certificates.iter().filter_map(|der| X509Certificate::from_der(der).ok());
    let own: Vec<_> = own.map(|(_, certificate)| certificate).collect();
    let mut scopes: Vec<Scope> = Vec::new();
    let mut due = Vec::new();
    for der in lists {
        let (_, list) = CertificateRevocationList::from_der(der).map_err(|e| e.to_string())?;
        if !is_signed(&list, &own) {
            return Err("it is not signed by the authority it names".to_string());
        }
        let scope = scope_of(&list);
        if scopes.contains(&scope) {
            return Err("two lists are of one issuer, and only one would count".to_string());
        }
        scopes.push(scope);
        due.extend(list.next_update().map(|at| at.timestamp()));
    }
    Ok(due)
}
