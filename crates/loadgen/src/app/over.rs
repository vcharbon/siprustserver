//! What each party's SIP goes over: UDP, or TCP or TLS connections it keeps to the
//! outside addresses of the system under test.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::ValueEnum;
use scenario_harness::egress::{EgressPolicy, Way};
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};

use crate::driver::CALLER;
use crate::mux::connections::{
    ByAddress, ConnectedParty, ConnectionLog, OverConnections, PartyConnections, PartySpec,
    TlsParties,
};
use crate::MuxCore;

/// The file of `--out-dir` that says when each connection opened and ended.
pub const CONNECTIONS_FILE: &str = "connections.jsonl";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Over {
    Udp,
    Tcp,
    Tls,
}

impl std::fmt::Display for Over {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Over::Udp => "udp",
            Over::Tcp => "tcp",
            Over::Tls => "tls",
        })
    }
}

/// A party and what its SIP goes over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartyOver {
    pub party: String,
    pub over: Over,
}

impl std::str::FromStr for PartyOver {
    type Err = String;

    /// Reads `party=transport`.
    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("{text:?} is no party=udp|tcp|tls");
        let (party, over) = text.split_once('=').ok_or_else(wrong)?;
        let over = Over::from_str(over, true).map_err(|_| wrong())?;
        Ok(Self { party: party.to_string(), over })
    }
}

/// An outside address of the system under test, and whom it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    pub outside: crate::mux::connections::Outside,
    /// The transport of the parties that connect to it; `None` is every party on
    /// connections.
    pub over: Option<Over>,
}

impl std::str::FromStr for Outside {
    type Err = String;

    /// Reads `name@ip:port`, then `/tcp`, `/tls` or nothing.
    fn from_str(text: &str) -> Result<Self, String> {
        let (outside, over) = match text.rsplit_once('/') {
            None => (text, None),
            Some((outside, "tcp")) => (outside, Some(Over::Tcp)),
            Some((outside, "tls")) => (outside, Some(Over::Tls)),
            Some(_) => return Err(format!("{text:?} ends in neither /tcp nor /tls")),
        };
        Ok(Self { outside: outside.parse()?, over })
    }
}

#[derive(Debug, Clone, clap::Args)]
pub struct OverArgs {
    /// What the parties' SIP goes over. Over TCP and TLS each party keeps a connection
    /// open to every `--outside`, opens it again at once when it ends, and answers on
    /// the connection a request came on.
    #[arg(long, value_enum, default_value = "udp")]
    pub transport: Over,
    /// What the SIP of one party, `alice`, `bob` or `charlie`, goes over in place of
    /// `--transport`: `alice=tls`. Repeatable, or several with commas.
    #[arg(long, value_name = "PARTY=TRANSPORT", value_delimiter = ',')]
    pub party_transport: Vec<PartyOver>,
    /// A party on TCP or TLS that the system never connects to: it places and receives
    /// calls on the connections it opened, and one opened to it is refused, written down
    /// and counted in the report. Repeatable, or several with commas.
    #[arg(long, value_name = "PARTY", value_delimiter = ',')]
    pub no_listen: Vec<String>,
    /// An outside address of the system under test, `<name>@<ip>:<port>`, the name its
    /// certificate is for, then `/tcp` or `/tls` where only the parties over it connect
    /// there. Repeatable, or several with commas; each party on connections needs one, and
    /// a caller on connections has `--target` among its own.
    #[arg(long = "outside", value_name = "NAME@IP:PORT[/TRANSPORT]", value_delimiter = ',')]
    pub outsides: Vec<Outside>,
    /// Over TLS, the directory of `ca.pem`, which vouches for every certificate, and of
    /// each party on TLS, `alice`, `bob` or `charlie`: a `.pem` and a `.key`.
    #[arg(long)]
    pub tls_dir: Option<PathBuf>,
    /// A JSON file of the parties on connections, in place of the flags above: a list of
    /// `address`, that of one of the run's parties, `transport`, `listens`, `outsides`, and
    /// over TLS `certificates`, a directory, and `name`, the party's own there. A party it
    /// does not name is on UDP.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["transport", "party_transport", "no_listen", "outsides", "tls_dir"]
    )]
    pub parties: Option<PathBuf>,
}

/// A party as the flags state it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stated<'a> {
    role: &'a str,
    at: SocketAddr,
    over: Over,
    listens: bool,
}

impl Stated<'_> {
    /// Where a call pinned to it goes, and how, one over TLS proving its role's name.
    fn way(&self) -> Option<(SocketAddr, Way)> {
        let over = match self.over {
            Over::Udp => return None,
            Over::Tcp => crate::mux::connections::Over::Tcp,
            Over::Tls => crate::mux::connections::Over::Tls,
        };
        Some((self.at, over.way(self.listens, Some(self.role))))
    }
}

impl OverArgs {
    /// The parties of `roles`, one an address: two that share one are one endpoint, and
    /// are refused where they do not go over the same or only one listens.
    fn parties<'a>(&self, roles: &[(&'a str, SocketAddr)]) -> Result<Vec<Stated<'a>>, String> {
        let named = self.party_transport.iter().map(|stated| &stated.party).chain(&self.no_listen);
        for name in named {
            if !roles.iter().any(|(role, _)| role == name) {
                return Err(format!("{name:?} is no party of the run"));
            }
        }
        let mut parties: Vec<Stated<'a>> = Vec::new();
        for (role, at) in roles {
            let own = self.party_transport.iter().rev().find(|stated| stated.party == *role);
            let over = own.map_or(self.transport, |stated| stated.over);
            let listens = !self.no_listen.iter().any(|name| name == role);
            if over == Over::Udp && !listens {
                return Err(format!("--no-listen {role}: it is on udp, which has no connection"));
            }
            let party = Stated { role, at: *at, over, listens };
            match parties.iter().find(|earlier| earlier.at == *at) {
                None => parties.push(party),
                Some(earlier) if (earlier.over, earlier.listens) == (over, listens) => {}
                Some(earlier) => {
                    let first = earlier.role;
                    return Err(format!(
                        "{first} and {role} are one endpoint, {at}: one transport"
                    ));
                }
            }
        }
        Ok(parties)
    }

    /// The addresses a party over `over` connects to.
    fn outsides_of(&self, over: Over) -> Vec<crate::mux::connections::Outside> {
        let its = self.outsides.iter().filter(|one| one.over.is_none_or(|stated| stated == over));
        its.map(|one| one.outside.clone()).collect()
    }

    /// `party`, on connections, with what secures them.
    fn connected(&self, party: Stated<'_>, clock: &Clock) -> Result<ConnectedParty, String> {
        let Stated { role, at, over, listens } = party;
        let outsides = self.outsides_of(over);
        if outsides.is_empty() {
            return Err(format!("{role} is on {over}, and no --outside address is for it"));
        }
        let securing = match (over, self.tls_dir.as_deref()) {
            (Over::Tls, None) => return Err(format!("{role} is on tls, which reads --tls-dir")),
            (Over::Tls, Some(dir)) => {
                TlsParties::read(dir, &[(role, at)], outsides, clock.clone())?.securing(at)?
            }
            _ => {
                let to: Vec<SocketAddr> = outsides.iter().map(|one| one.address).collect();
                Arc::new(ByAddress::new(&to)?)
            }
        };
        Ok(ConnectedParty { at, securing, listens })
    }
}

/// The parties on connections, and how a call pinned to each reaches it.
type Connected = (Vec<ConnectedParty>, BTreeMap<SocketAddr, Way>);

/// Why faults of datagrams are refused to a run with no party on UDP.
const NO_DATAGRAM: &str =
    "a loss, a copy, a delay and an echo are of datagrams: no party is on UDP";

/// The parties of `file`, each at the address of one of `roles`, what secures them read. The
/// caller, where it is one of them, keeps a connection to `target`.
fn stated_in(
    file: &Path,
    roles: &[(&str, SocketAddr)],
    target: SocketAddr,
    changes_datagrams: bool,
    clock: &Clock,
) -> Result<Connected, String> {
    let at = |why: String| format!("--parties {}: {why}", file.display());
    let text = std::fs::read_to_string(file).map_err(|e| at(e.to_string()))?;
    let stated: Vec<PartySpec> = serde_json::from_str(&text).map_err(|e| at(e.to_string()))?;
    for party in &stated {
        let its: Vec<_> = roles.iter().filter(|(_, bound)| *bound == party.address).collect();
        if its.is_empty() {
            return Err(at(format!("no party of the run is at {}", party.address)));
        }
        if its.iter().any(|(role, _)| *role == CALLER) && !party.reaches(target) {
            return Err(at(format!("{CALLER} calls {target}, which is none of its outsides")));
        }
    }
    let is_stated = |bound: &SocketAddr| stated.iter().any(|party| party.address == *bound);
    if changes_datagrams && roles.iter().all(|(_, bound)| is_stated(bound)) {
        return Err(NO_DATAGRAM.to_string());
    }
    let connected = |party: &PartySpec| {
        party.connected(clock).map_err(|why| at(format!("the party at {}: {why}", party.address)))
    };
    let ways = stated.iter().map(PartySpec::way).collect();
    Ok((stated.iter().map(connected).collect::<Result<_, _>>()?, ways))
}

/// The fabric the parties are bound on, and what notes their connections.
pub(super) struct Fabric {
    pub network: Arc<dyn SignalingNetwork>,
    connections: Option<Arc<OverConnections>>,
    ways: BTreeMap<SocketAddr, Way>,
}

/// The fabric `args` ask for, for the parties at `roles`, toward `target`: connections for
/// the parties on them, UDP for the others.
pub(super) fn fabric(
    args: &OverArgs,
    roles: &[(&str, SocketAddr)],
    target: SocketAddr,
    changes_datagrams: bool,
    clock: &Clock,
) -> std::io::Result<Fabric> {
    let refused = |why: String| Error::new(ErrorKind::InvalidInput, why);
    let real: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    if let Some(file) = &args.parties {
        let stated = stated_in(file, roles, target, changes_datagrams, clock);
        let (connected, ways) = stated.map_err(refused)?;
        return over_connections(real, connected, ways, clock);
    }
    let parties = args.parties(roles).map_err(refused)?;
    let on_connections = |party: &&Stated<'_>| party.over != Over::Udp;
    if !parties.iter().any(|party| on_connections(&party)) {
        return Ok(Fabric { network: real, connections: None, ways: BTreeMap::new() });
    }
    let caller = parties.iter().filter(on_connections).find(|party| party.role == CALLER);
    let reaches = |party: &Stated<'_>| {
        args.outsides_of(party.over).iter().any(|outside| outside.address == target)
    };
    if caller.is_some_and(|caller| !reaches(caller)) {
        return Err(refused(format!("--target {target} is no --outside address of {CALLER}")));
    }
    if changes_datagrams && parties.iter().all(|party| party.over != Over::Udp) {
        return Err(refused(NO_DATAGRAM.to_string()));
    }
    let ways = parties.iter().filter_map(Stated::way).collect();
    let connected = parties.iter().filter(on_connections);
    let connected = connected.map(|party| args.connected(*party, clock));
    let connected = connected.collect::<Result<_, String>>().map_err(refused)?;
    over_connections(real, connected, ways, clock)
}

/// `real` with the parties `connected` on connections of it.
fn over_connections(
    real: Arc<dyn SignalingNetwork>,
    connected: Vec<ConnectedParty>,
    ways: BTreeMap<SocketAddr, Way>,
    clock: &Clock,
) -> std::io::Result<Fabric> {
    let over = OverConnections::new(real, connected, clock.clone());
    let over = Arc::new(over.map_err(|why| Error::new(ErrorKind::InvalidInput, why))?);
    Ok(Fabric { network: over.clone(), connections: Some(over), ways })
}

impl Fabric {
    /// `policy`, each call it pins to a party on connections pinned over them.
    pub fn pinned(&self, policy: EgressPolicy) -> EgressPolicy {
        match policy {
            EgressPolicy::ApiCallPin if !self.ways.is_empty() => {
                EgressPolicy::ApiCallPinOver(self.ways.clone())
            }
            _ => policy,
        }
    }

    /// Resolves once every connection the parties of `core` keep is open and taken up;
    /// each is supervised from then on.
    pub async fn connected(&self, core: &MuxCore) -> std::io::Result<()> {
        match &self.connections {
            Some(over) => over.connected(core).await,
            None => Ok(()),
        }
    }

    /// What its connections went through; `None` where every party is on UDP.
    pub fn log(&self) -> Option<Arc<ConnectionLog>> {
        self.connections.as_ref().map(|over| over.log())
    }

    /// The connections of `roles`, bound on it; none over UDP.
    pub fn parties(&self, roles: &[(&str, SocketAddr)]) -> Option<PartyConnections> {
        self.log().map(|log| PartyConnections::new(log, roles))
    }

    /// Writes what the connections of `core`'s parties went through to
    /// [`CONNECTIONS_FILE`] of `dir`.
    pub fn write_log(&self, dir: &Path, core: &MuxCore) -> std::io::Result<()> {
        let Some(log) = self.log() else { return Ok(()) };
        std::fs::write(
            dir.join(CONNECTIONS_FILE),
            log.lines(core.turned_away(), core.accept_failures()),
        )
    }
}

#[cfg(test)]
#[path = "over_tests.rs"]
mod tests;
