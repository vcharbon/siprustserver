//! What a served service states of the connections it takes
//! ([`HttpService::limits`](super::HttpService::limits)), and why a
//! transport closed one it did not hand the service
//! ([`HttpService::refused`](super::HttpService::refused)).

use std::num::NonZeroUsize;
use std::time::Duration;

use super::MAX_BODY_BYTES;

/// The bounds a transport holds a service's connections to. The default
/// states none past [`MAX_BODY_BYTES`]: every connection taken, held as long
/// as its peer keeps it, a head as long as the transport's own buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerLimits {
    /// The largest request body carried. A declared length past it is
    /// answered `413` on the head, before a byte of the body; a body that
    /// streams past it is answered `413` and its connection closed.
    pub max_body_bytes: usize,
    /// The largest head read, at least 8,192 bytes; `None`, the transport's
    /// own buffer (hyper's, about 400 KB). A head past it is answered `431`
    /// and its connection closed.
    pub max_head_bytes: Option<usize>,
    /// The longest a head takes, from the first byte read of it to its
    /// last, however slowly its bytes come; past it, the connection is
    /// closed with no answer. A head whose first bytes came in the same
    /// read as the previous request's are counted from the answer under
    /// [`ServerLimits::idle`], so it may take the idle and the head
    /// deadline both.
    pub head: Option<Duration>,
    /// The longest a body takes, from its head read to its last byte; past
    /// it, the connection is closed with no answer.
    pub body: Option<Duration>,
    /// The longest a connection holds no request: from its accept, or from
    /// the service producing the answer to its last request, to the first
    /// byte read of its next head; past it, the connection is closed. The
    /// time the answer takes to be written counts against it: a service
    /// that answers a large body states an idle deadline its reader can
    /// read that body in, or the answer is cut.
    pub idle: Option<Duration>,
    /// The most connections held at once; one accepted past it is closed
    /// before a byte is read.
    pub max_connections: Option<NonZeroUsize>,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: MAX_BODY_BYTES,
            max_head_bytes: None,
            head: None,
            body: None,
            idle: None,
            max_connections: None,
        }
    }
}

impl ServerLimits {
    /// Whether these limits time a connection: a head or an idle deadline.
    pub fn times_connections(&self) -> bool {
        self.head.is_some() || self.idle.is_some()
    }
}

/// Why a transport closed a connection, or refused a request, without
/// handing it to the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Refusal {
    /// Its peer is not one the service admits
    /// ([`HttpService::admits`](super::HttpService::admits)): closed at
    /// accept, before a byte is read.
    Unadmitted,
    /// It came while the service held [`ServerLimits::max_connections`]:
    /// closed at accept, before a byte is read.
    OverCap,
    /// Its body was past [`ServerLimits::max_body_bytes`]: answered `413`.
    TooLarge,
    /// Its head did not parse, or was past
    /// [`ServerLimits::max_head_bytes`]: answered `400` or `431`; or its
    /// body did not read (a malformed chunk): closed with no answer.
    Malformed,
    /// Its head took longer than [`ServerLimits::head`].
    HeadDeadline,
    /// Its body took longer than [`ServerLimits::body`].
    BodyDeadline,
    /// It held no request for longer than [`ServerLimits::idle`].
    Idle,
}

impl Refusal {
    /// Every refusal, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::Unadmitted,
        Self::OverCap,
        Self::TooLarge,
        Self::Malformed,
        Self::HeadDeadline,
        Self::BodyDeadline,
        Self::Idle,
    ];

    /// Its name as a metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unadmitted => "unadmitted",
            Self::OverCap => "over_cap",
            Self::TooLarge => "too_large",
            Self::Malformed => "malformed",
            Self::HeadDeadline => "head_deadline",
            Self::BodyDeadline => "body_deadline",
            Self::Idle => "idle",
        }
    }
}
