//! Why a worker of several homes was not spawned
//! ([`B2buaCore::spawn_homed`](super::B2buaCore::spawn_homed)).

/// Why the homes a worker was given were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomesRefused {
    /// The configuration's homes fail their check: its findings.
    Config(String),
    /// The worker was given another number of endpoints than the homes its
    /// configuration states.
    Endpoints {
        /// The homes the configuration states.
        stated: usize,
        /// The endpoints given.
        given: usize,
    },
    /// The transaction layer refused the homes, nothing spawned.
    Layer(sip_txn::SpawnError),
}

impl std::fmt::Display for HomesRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(findings) => f.write_str(findings),
            Self::Endpoints { stated, given } => {
                write!(f, "{stated} homes stated and {given} endpoints given: one per home")
            }
            Self::Layer(refused) => write!(f, "the transaction layer refused the homes: {refused}"),
        }
    }
}

impl std::error::Error for HomesRefused {}
