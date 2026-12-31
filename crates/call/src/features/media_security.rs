//! How the media of each side of a call a relay anchors is secured, and the
//! SRTP suites a side is spoken to in.

use serde::{Deserialize, Serialize};

/// The security of each side of a call a relay anchors: the side facing the
/// caller, and the side facing every leg the call dials.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSecurity {
    pub caller: SideSecurity,
    pub callee: SideSecurity,
}

/// How a relay carries a party's media: a side is one or the other for the
/// session's life, whatever its party asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SideSecurity {
    /// RTP in the clear.
    #[default]
    Plain,
    /// SRTP keyed by the descriptions (RFC 4568), ended at the relay, under
    /// one of `suites`, offered in this order.
    Secured { suites: Vec<SrtpSuite> },
}

impl SideSecurity {
    /// The suites the side is secured under; `None` for a plain one.
    pub fn suites(&self) -> Option<&[SrtpSuite]> {
        match self {
            Self::Plain => None,
            Self::Secured { suites } => Some(suites),
        }
    }
}

/// A crypto suite a side may be secured under, written by its registered
/// name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SrtpSuite {
    #[serde(rename = "AEAD_AES_256_GCM")]
    AeadAes256Gcm,
    #[serde(rename = "AEAD_AES_128_GCM")]
    AeadAes128Gcm,
    #[serde(rename = "AES_CM_128_HMAC_SHA1_80")]
    AesCm128HmacSha1_80,
}

impl SrtpSuite {
    /// Every suite a side may be secured under, the strongest first.
    pub const ALL: [Self; 3] =
        [Self::AeadAes256Gcm, Self::AeadAes128Gcm, Self::AesCm128HmacSha1_80];

    /// The name a `crypto` attribute gives the suite.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AeadAes256Gcm => "AEAD_AES_256_GCM",
            Self::AeadAes128Gcm => "AEAD_AES_128_GCM",
            Self::AesCm128HmacSha1_80 => "AES_CM_128_HMAC_SHA1_80",
        }
    }

    /// The suite of that name; `None` for any other.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| suite.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suite_is_recorded_by_the_name_a_description_gives_it() {
        for suite in SrtpSuite::ALL {
            let written = serde_json::to_value(suite).unwrap();
            assert_eq!(written.as_str(), Some(suite.name()));
            assert_eq!(SrtpSuite::from_name(suite.name()), Some(suite));
        }
        assert_eq!(SrtpSuite::from_name("AES_CM_128_HMAC_SHA1_32"), None);
    }
}
