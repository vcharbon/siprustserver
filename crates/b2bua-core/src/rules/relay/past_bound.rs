//! The bounds of its next hop's first ingress (ADR-0001) an INVITE the
//! B2BUA would dial passes, each a closed reason a leg is not dialled for.
//! Text a caller sent can take an INVITE past either, so a refusal for one
//! is counted under its reason (`b2bua_legs_not_dialled_total`) and logs
//! nothing per call.

/// Why a leg is not dialled: its INVITE would pass a bound its next hop
/// reads a new request under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastBound {
    /// The head's lines, the start line included (`relay::dialled_head`).
    HeadLines,
    /// The line of its From or To as the B2BUA writes it, stated or relayed
    /// ([`super::dialled_from_line`], [`super::dialled_to_line`]).
    IdentityLine,
}

impl PastBound {
    /// Every reason, in the order the counter lists them.
    pub const ALL: [PastBound; 2] = [PastBound::HeadLines, PastBound::IdentityLine];

    /// The reason's label.
    pub fn label(self) -> &'static str {
        match self {
            PastBound::HeadLines => "head_lines",
            PastBound::IdentityLine => "identity_line",
        }
    }
}
