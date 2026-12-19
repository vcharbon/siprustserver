//! The values of one config generation: the part of [`B2buaConfig`] a call
//! reads under the generation it pinned at its creation, on whichever node
//! serves it (ADR-0076 §5). Every other field of [`B2buaConfig`] is a node
//! value, the node's own and never pinned.

use super::B2buaConfig;
use crate::release_reason::CancelReason;
use crate::service_params::ServiceParams;
use sip_message::generators::RelayPolicy;

/// The generation values of [`B2buaConfig`], field for field: what a
/// deployment states of the calls it treats, as opposed to what a node binds,
/// bounds and times. A node composes a pinned call's whole configuration from
/// its own node values and these ([`B2buaConfig::with_generation`]).
#[derive(Clone, Debug)]
pub struct GenerationValues {
    /// As `B2buaConfig::relay_headers` states it.
    pub relay_headers: Vec<String>,
    /// As `B2buaConfig::privacy_service` states it.
    pub privacy_service: bool,
    /// As `B2buaConfig::relay_policy` states it.
    pub relay_policy: RelayPolicy,
    /// As `B2buaConfig::relayed_cancel_reason` states it.
    pub relayed_cancel_reason: CancelReason,
    /// As `B2buaConfig::own_release_reason` states it.
    pub own_release_reason: Option<String>,
    /// As `B2buaConfig::default_sdp` states it.
    pub default_sdp: Option<Vec<u8>>,
    /// As `B2buaConfig::service_params` states it.
    pub service_params: ServiceParams,
}

impl Default for GenerationValues {
    /// The generation values of the default `B2buaConfig`.
    fn default() -> Self {
        B2buaConfig::default().generation_values()
    }
}

impl B2buaConfig {
    /// This configuration's generation values.
    pub fn generation_values(&self) -> GenerationValues {
        GenerationValues {
            relay_headers: self.relay_headers.clone(),
            privacy_service: self.privacy_service,
            relay_policy: self.relay_policy.clone(),
            relayed_cancel_reason: self.relayed_cancel_reason,
            own_release_reason: self.own_release_reason.clone(),
            default_sdp: self.default_sdp.clone(),
            service_params: self.service_params.clone(),
        }
    }

    /// The whole configuration a call pinned to the generation of `values`
    /// reads on this node: this configuration's node values, and `values`.
    pub fn with_generation(&self, values: &GenerationValues) -> B2buaConfig {
        let GenerationValues {
            relay_headers,
            privacy_service,
            relay_policy,
            relayed_cancel_reason,
            own_release_reason,
            default_sdp,
            service_params,
        } = values.clone();
        B2buaConfig {
            relay_headers,
            privacy_service,
            relay_policy,
            relayed_cancel_reason,
            own_release_reason,
            default_sdp,
            service_params,
            ..self.clone()
        }
    }
}

#[cfg(test)]
mod tests;
