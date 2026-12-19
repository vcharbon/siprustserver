//! The whole configurations one node keeps of the config generations its
//! calls pin (ADR-0076 §5): each composed once from the node's own values and
//! the generation's ([`B2buaConfig::with_generation`]), then shared by every
//! turn of every call that pins it. An entry goes once the source no longer
//! holds its generation: each time the node resolves a generation it does not
//! keep, it asks the source of every one it keeps.

use std::sync::{Arc, RwLock};

use b2bua_core::config_generation::ConfigGenerationId;

use super::ConfigGenerationSource;
use crate::config::B2buaConfig;
use crate::poison::{read, write, CONFIG_GENERATIONS};

/// A node's source of config generations, with the configurations it keeps.
pub(crate) struct KeptGenerations {
    source: Arc<dyn ConfigGenerationSource>,
    kept: RwLock<Vec<(ConfigGenerationId, Arc<B2buaConfig>)>>,
}

impl KeptGenerations {
    /// `source`'s generations, none kept yet.
    pub(crate) fn new(source: Arc<dyn ConfigGenerationSource>) -> Self {
        Self { source, kept: RwLock::new(Vec::new()) }
    }

    /// The source the embedder gave the node.
    pub(crate) fn source(&self) -> &dyn ConfigGenerationSource {
        self.source.as_ref()
    }

    /// The whole configuration a call pinned to `generation` reads on the
    /// node `node` configures: the one kept, else composed from the values
    /// the source answers and kept. `None` when the node keeps none and the
    /// source does not hold `generation`.
    pub(crate) fn config_of(
        &self,
        node: &B2buaConfig,
        generation: ConfigGenerationId,
    ) -> Option<Arc<B2buaConfig>> {
        if let Some(config) = self.kept(generation) {
            return Some(config);
        }
        let values = self.source.values(generation);
        self.drop_retired();
        let composed = Arc::new(node.with_generation(values?.as_ref()));
        let mut kept = write(&self.kept, CONFIG_GENERATIONS);
        if let Some((_, config)) = kept.iter().find(|(id, _)| *id == generation) {
            return Some(config.clone());
        }
        kept.push((generation, composed.clone()));
        Some(composed)
    }

    /// The configuration kept of `generation`, the source asked nothing.
    pub(crate) fn kept(&self, generation: ConfigGenerationId) -> Option<Arc<B2buaConfig>> {
        let kept = read(&self.kept, CONFIG_GENERATIONS);
        kept.iter().find(|(id, _)| *id == generation).map(|(_, config)| config.clone())
    }

    /// Drop every kept generation the source no longer holds; the source is
    /// asked with no lock held.
    fn drop_retired(&self) {
        let ids: Vec<ConfigGenerationId> =
            read(&self.kept, CONFIG_GENERATIONS).iter().map(|(id, _)| *id).collect();
        let retired: Vec<ConfigGenerationId> =
            ids.into_iter().filter(|id| self.source.values(*id).is_none()).collect();
        if !retired.is_empty() {
            write(&self.kept, CONFIG_GENERATIONS).retain(|(id, _)| !retired.contains(id));
        }
    }
}

#[cfg(test)]
mod tests;
