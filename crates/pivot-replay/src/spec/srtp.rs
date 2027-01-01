//! What a lane states of SRTP: the ends whose media is protected, each with
//! its crypto suites, their keys in the descriptions (RFC 4568).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use srtp::Suite;

/// A crypto suite, by the name a `crypto` attribute gives it (RFC 4568 §6.2,
/// RFC 7714 §14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SrtpSuite {
    #[serde(rename = "AEAD_AES_256_GCM")]
    AeadAes256Gcm,
    #[serde(rename = "AEAD_AES_128_GCM")]
    AeadAes128Gcm,
    #[serde(rename = "AES_CM_128_HMAC_SHA1_80")]
    AesCm128HmacSha1_80,
}

impl SrtpSuite {
    /// Every suite, in the order an end that states none offers them.
    pub const ALL: [Self; 3] =
        [Self::AeadAes256Gcm, Self::AeadAes128Gcm, Self::AesCm128HmacSha1_80];

    /// The suite as the `srtp` crate holds it.
    pub const fn suite(self) -> Suite {
        match self {
            Self::AeadAes256Gcm => Suite::AeadAes256Gcm,
            Self::AeadAes128Gcm => Suite::AeadAes128Gcm,
            Self::AesCm128HmacSha1_80 => Suite::AesCm128HmacSha1_80,
        }
    }
}

/// An end whose media is SRTP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SrtpEnd {
    /// The suites its offers state and its answers take, in its order;
    /// [`SrtpSuite::ALL`] where it states none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suites: Vec<SrtpSuite>,
}

impl SrtpEnd {
    /// Its suites in its order, each once.
    pub fn suites(&self) -> Vec<Suite> {
        let stated = if self.suites.is_empty() { &SrtpSuite::ALL[..] } else { &self.suites };
        stated.iter().fold(Vec::new(), |mut suites, suite| {
            if !suites.contains(&suite.suite()) {
                suites.push(suite.suite());
            }
            suites
        })
    }
}

/// The ends of a lane whose media is SRTP; RTP on an end that is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SrtpEnds {
    /// The endpoints that place the calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<SrtpEnd>,
    /// The endpoints a call dials before they place any
    /// (`crate::lanes::sides`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub called: Option<SrtpEnd>,
}

impl SrtpEnds {
    /// Whether both ends are RTP.
    pub fn is_rtp(&self) -> bool {
        self.caller.is_none() && self.called.is_none()
    }

    /// The end at the called side where `called`, else at the caller's.
    pub fn end(&self, called: bool) -> Option<&SrtpEnd> {
        if called {
            self.called.as_ref()
        } else {
            self.caller.as_ref()
        }
    }
}
