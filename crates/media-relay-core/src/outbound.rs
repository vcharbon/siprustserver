//! What leaves toward a secured side's party, sealed under one key of ours.

use std::time::Duration;

use srtp::Suite;

use crate::answers::{ExpectFarError, Unsealed};
use crate::security::OurKey;

/// The keys given for one epoch of a side.
#[derive(Debug)]
pub(crate) struct Outbound {}

impl Outbound {
    pub(crate) fn holding(_ours: Vec<OurKey>) -> Self {
        Self {}
    }

    pub(crate) fn serves(&self, _tag: u32, _suite: Suite) -> Result<(), ExpectFarError> {
        Ok(())
    }

    pub(crate) fn speak(&mut self, _tag: u32) {}

    pub(crate) fn seal(&mut self, _: &mut [u8], _: usize, _: Duration) -> Result<usize, Unsealed> {
        Err(Unsealed::KeySpent)
    }
}
