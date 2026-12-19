//! Which way a far party's stream flows, as its controller states it.

/// The direction a far party's description states of its stream (RFC 3264
/// §6.1), from that party's view: `SendOnly` is a party that sends and
/// receives nothing. The relay sends a party RTP only when its direction
/// receives; RTCP is sent whatever the direction (RFC 3264 §5.1). What a
/// party sends against its own direction is not dropped for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Direction {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    /// Whether a party stating this direction receives RTP: `SendRecv` and
    /// `RecvOnly`.
    pub fn receives(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::RecvOnly)
    }
}
