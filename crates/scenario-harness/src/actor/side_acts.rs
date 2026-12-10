//! What an endpoint sends beside its call's own exchanges, each a deviation
//! its spec declares: a stray once its dialog ended, a late copy of one of
//! its messages, an INVITE re-attempted after its call, and the answer of a
//! callee to the new call such a re-attempt opens. A stray inside the call is
//! a goal step ([`super::GoalStep::Stray`]).

/// The side acts one endpoint declares; none by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SideActs {
    /// A stray sent once the endpoint's dialog ended ([`super::LateStray`]).
    pub after_end: Option<super::LateStray>,
    /// One of the endpoint's messages sent again off its peer's transaction
    /// hold ([`super::LateCopy`]).
    pub late_copy: Option<super::LateCopy>,
    /// The caller's INVITE sent again once its call ended
    /// ([`super::Reattempt`]).
    pub reattempt: Option<super::Reattempt>,
    /// How a callee answers the new call a re-attempt may open
    /// ([`super::NewCall`]).
    pub new_call: Option<super::NewCall>,
}

impl SideActs {
    /// Whether the endpoint sends anything once its call ended.
    pub fn after_the_call(&self) -> bool {
        self.after_end.is_some() || self.late_copy.is_some()
    }
}
