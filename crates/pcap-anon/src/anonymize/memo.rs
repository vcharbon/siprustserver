//! A document's model strings repeat: its addresses, URIs and tags are a few
//! distinct texts named by every message. Each is rewritten once.

use std::cell::RefCell;
use std::collections::HashMap;

/// The rewrites already done under one function of the text alone.
#[derive(Default)]
pub(super) struct Memo(RefCell<HashMap<String, String>>);

impl Memo {
    /// `rewrite(text)`, run on the first sight of `text` only.
    pub(super) fn of(&self, text: &str, rewrite: impl Fn(&str) -> String) -> String {
        if let Some(done) = self.0.borrow().get(text) {
            return done.clone();
        }
        let done = rewrite(text);
        self.0.borrow_mut().insert(text.to_string(), done.clone());
        done
    }
}
