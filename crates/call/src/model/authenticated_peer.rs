//! [`AuthenticatedPeer`]: who sent the INVITE of a call, as the connection it came
//! on proved it, kept on the record so every node asks about the call with the same.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// The most bytes kept of a certificate's names together, of its issuer's name and
/// of its serial number: a record is replicated, and the peer writes these.
const NAMES_MAX: usize = 2_048;
const ISSUER_MAX: usize = 1_024;
const SERIAL_MAX: usize = 64;

/// The authenticated peer whose INVITE opened a call: facts of the connection the
/// INVITE came on, none of them read from the message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedPeer {
    /// The name the peers' policy gave it, that of the caller's leg.
    pub name: String,
    /// `None` for a peer its address alone names.
    pub certificate: Option<CertificateFacts>,
    /// The address it connected from, and the node's own it connected to.
    pub from: SocketAddr,
    pub reached: SocketAddr,
    /// The version of TLS the connection runs, `1.2` or `1.3`.
    pub tls: String,
}

/// What a peer's verified certificate states of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateFacts {
    /// The labels of the configured authorities that vouch for it.
    pub authorities: Vec<String>,
    /// The names it is for, in its order, as many as 2 KB hold.
    pub names: Vec<String>,
    /// Whether [`names`](Self::names) are all of them: where they are not, a name
    /// missing there says nothing.
    pub are_all_names: bool,
    /// The DER of its issuer's name; `None` past 1 KB.
    #[serde(with = "serde_bytes")]
    pub issuer: Option<Vec<u8>>,
    /// Its serial number; `None` past 64 bytes.
    #[serde(with = "serde_bytes")]
    pub serial: Option<Vec<u8>>,
    /// The SHA-256 of the certificate: it alone tells it from any other.
    #[serde(with = "serde_bytes")]
    pub fingerprint: Vec<u8>,
}

impl CertificateFacts {
    /// The facts of the certificate `authorities` vouch for, bounded.
    pub fn new(
        authorities: Vec<String>,
        names: &[String],
        issuer: &[u8],
        serial: &[u8],
        fingerprint: &[u8],
    ) -> Self {
        let mut room = NAMES_MAX;
        let mut kept = Vec::new();
        for name in names {
            let Some(left) = room.checked_sub(name.len()) else { break };
            room = left;
            kept.push(name.clone());
        }
        Self {
            authorities,
            are_all_names: kept.len() == names.len(),
            names: kept,
            issuer: (issuer.len() <= ISSUER_MAX).then(|| issuer.to_vec()),
            serial: (serial.len() <= SERIAL_MAX).then(|| serial.to_vec()),
            fingerprint: fingerprint.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(names: &[String], issuer: usize, serial: usize) -> CertificateFacts {
        CertificateFacts::new(vec!["root".into()], names, &vec![1; issuer], &vec![2; serial], &[3])
    }

    #[test]
    fn what_a_peer_writes_is_kept_whole_or_told_missing() {
        let short = vec!["sip.example.com".to_string(); 3];
        let whole = facts(&short, ISSUER_MAX, SERIAL_MAX);
        assert_eq!((whole.names.len(), whole.are_all_names), (3, true));
        assert!(whole.issuer.is_some() && whole.serial.is_some());
        let long = vec!["a".repeat(250); 100];
        let cut = facts(&long, ISSUER_MAX + 1, SERIAL_MAX + 1);
        assert_eq!((cut.names.len(), cut.are_all_names), (8, false));
        assert_eq!((cut.issuer, cut.serial), (None, None));
    }
}
