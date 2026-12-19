//! What the SUT's node is given beside its configuration, each set on its
//! own: the source of its config generations and the sink of its rewrite
//! point's notes.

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
}
