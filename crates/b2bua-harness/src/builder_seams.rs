//! What the SUT's node is given beside its configuration, each set on its
//! own: the source of its config generations, the sink of its rewrite
//! point's notes and the seed of its identifier generator.

use std::sync::Arc;

use crate::B2buaSutBuilder;

impl B2buaSutBuilder {
    /// Hand the notes of the SUT's rewrite point to `sink`
    /// ([`b2bua::B2buaDeps::rewrite_notes`]). Default: dropped.
    pub fn rewrite_notes(mut self, sink: b2bua::RewriteNotes) -> Self {
        self.rewrite_notes = Some(sink);
        self
    }

    /// Give the SUT `source`'s config generations: every call it creates pins
    /// the source's current one ([`b2bua::B2buaDeps::generations`]). Default: none.
    pub fn generations(
        mut self,
        source: Arc<dyn b2bua::generation_source::ConfigGenerationSource>,
    ) -> Self {
        self.generations = Some(source);
        self
    }

    /// Seed the node's tag, branch and Call-ID generator with `seed` in place
    /// of [`DEFAULT_ID_SEED`]. Two nodes of one scene draw distinct
    /// identifiers only under distinct seeds, as two deployed nodes do under
    /// their own keys.
    pub fn id_seed(mut self, seed: u64) -> Self {
        self.id_seed = seed;
        self
    }
}

/// The seed of a [`B2buaSut`](crate::B2buaSut)'s identifier generator unless
/// [`B2buaSutBuilder::id_seed`] names another.
pub const DEFAULT_ID_SEED: u64 = 0xB2B0;
