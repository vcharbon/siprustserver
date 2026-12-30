//! What the parties' SIP goes over: UDP, or TCP or TLS connections they keep to the
//! outside addresses of the system under test.

use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::ValueEnum;
use sip_clock::Clock;
use sip_net::{RealSignalingNetwork, SignalingNetwork};

use crate::connections::{
    ByAddress, Outside, OverConnections, PartyConnections, SecuringOf, TlsParties,
};
use crate::MuxCore;

/// The file of `--out-dir` that says when each connection opened and ended.
pub const CONNECTIONS_FILE: &str = "connections.jsonl";

/// How long the parties have to be connected before the first call.
const CONNECTED_WITHIN: Duration = Duration::from_secs(30);

/// How long the system under test has to take up a connection the party counts open: over
/// TLS 1.3 the party's side of the handshake ends first, and a call to it is refused until
/// the other's does.
const TAKEN_UP_WITHIN: Duration = Duration::from_secs(1);

/// How often each party asks each address if it is there: a plain connection that carried
/// no message is closed after 32 s ([`StreamLimits`](sip_net::stream::StreamLimits)).
const SUPERVISED_EVERY: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Over {
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, clap::Args)]
pub struct OverArgs {
    /// What the parties' SIP goes over. Over TCP and TLS each party keeps a connection
    /// open to every `--outside`, opens it again at once when it ends, and answers on
    /// the connection a request came on.
    #[arg(long, value_enum, default_value = "udp")]
    pub transport: Over,
    /// An outside address of the system under test, `<name>@<ip>:<port>`, the name its
    /// certificate is for. Repeatable, or several with commas; required over TCP and TLS, `--target` among them.
    #[arg(long = "outside", value_name = "NAME@IP:PORT", value_delimiter = ',')]
    pub outsides: Vec<Outside>,
    /// Over TLS, the directory of `ca.pem`, which vouches for every certificate, and of
    /// `alice`, `bob` and `charlie`, each a `.pem` and a `.key`.
    #[arg(long)]
    pub tls_dir: Option<PathBuf>,
}

/// The fabric the parties are bound on, and what notes their connections.
pub(super) struct Fabric {
    pub network: Arc<dyn SignalingNetwork>,
    connections: Option<Arc<OverConnections>>,
    /// The addresses the parties keep a connection to.
    outsides: Vec<SocketAddr>,
    /// How many connections the parties keep.
    kept: usize,
}

/// The fabric `args` ask for, for the parties at `roles`, toward `target`.
pub(super) fn fabric(
    args: &OverArgs,
    roles: &[(&str, SocketAddr)],
    target: SocketAddr,
    changes_datagrams: bool,
    clock: &Clock,
) -> std::io::Result<Fabric> {
    let refused = |why: String| Error::new(ErrorKind::InvalidInput, why);
    let real: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
    if args.transport == Over::Udp {
        return Ok(Fabric { network: real, connections: None, outsides: Vec::new(), kept: 0 });
    }
    if !args.outsides.iter().any(|outside| outside.address == target) {
        return Err(refused(format!("--target {target} is no --outside address")));
    }
    if changes_datagrams {
        let why = "a loss, a copy, a delay and a retransmission are of datagrams: UDP alone";
        return Err(refused(why.to_string()));
    }
    let securing: SecuringOf = match (args.transport, args.tls_dir.as_deref()) {
        (Over::Tls, Some(dir)) => tls(dir, roles, args.outsides.clone(), clock).map_err(refused)?,
        (Over::Tls, None) => return Err(refused("--transport tls reads --tls-dir".to_string())),
        _ => {
            let at: Vec<SocketAddr> = args.outsides.iter().map(|one| one.address).collect();
            let plain = Arc::new(ByAddress::new(&at).map_err(refused)?);
            Arc::new(move |_| Ok(plain.clone()))
        }
    };
    let mut parties: Vec<SocketAddr> = roles.iter().map(|(_, at)| *at).collect();
    parties.sort();
    parties.dedup();
    let over = Arc::new(OverConnections::new(real, securing, clock.clone()));
    let kept = parties.len().saturating_mul(args.outsides.len());
    let outsides = args.outsides.iter().map(|one| one.address).collect();
    Ok(Fabric { network: over.clone(), connections: Some(over), outsides, kept })
}

fn tls(
    dir: &Path,
    roles: &[(&str, SocketAddr)],
    outsides: Vec<Outside>,
    clock: &Clock,
) -> Result<SecuringOf, String> {
    let parties = TlsParties::read(dir, roles, outsides, clock.clone())?;
    Ok(Arc::new(move |at| parties.securing(at)))
}

impl Fabric {
    /// Resolves once every connection the parties of `core` keep is open and taken up;
    /// each is supervised from then on.
    pub async fn connected(&self, core: &MuxCore) -> std::io::Result<()> {
        let Some(over) = &self.connections else { return Ok(()) };
        let log = over.log();
        let opened = tokio::time::timeout(CONNECTED_WITHIN, log.opened(self.kept)).await;
        opened.map_err(|_| {
            let why = format!("{} of {} connections opened", log.open_now(), self.kept);
            Error::new(ErrorKind::TimedOut, why)
        })?;
        tokio::time::sleep(TAKEN_UP_WITHIN).await;
        core.supervise(&self.outsides, SUPERVISED_EVERY);
        Ok(())
    }

    /// The connections of `roles`, bound on it; none over UDP.
    pub fn parties(&self, roles: &[(&str, SocketAddr)]) -> Option<PartyConnections> {
        self.connections.as_ref().map(|over| PartyConnections::new(over.log(), roles))
    }

    /// Writes what the connections went through to [`CONNECTIONS_FILE`] of `dir`.
    pub fn write_log(&self, dir: &Path) -> std::io::Result<()> {
        let Some(over) = &self.connections else { return Ok(()) };
        std::fs::write(dir.join(CONNECTIONS_FILE), over.log().lines())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        over: OverArgs,
    }

    /// The fabric the flags `line` give a run toward 192.0.2.1:5060, its refusal's text.
    fn refusal(line: &str, changes_datagrams: bool) -> Option<String> {
        let line = Line::try_parse_from(["loadgen"].into_iter().chain(line.split_whitespace()));
        let over = line.expect("the flags read").over;
        let target = "192.0.2.1:5060".parse().expect("an address");
        fabric(&over, &[], target, changes_datagrams, &Clock::test_at(0))
            .err()
            .map(|e| e.to_string())
    }

    #[test]
    fn connections_go_to_the_target_whole_and_with_certificates_over_tls() {
        let to = "--outside sip1.example@192.0.2.1:5060";
        assert_eq!(refusal("", true), None);
        assert_eq!(refusal(&format!("--transport tcp {to}"), false), None);
        for (line, changes_datagrams, says) in [
            ("--transport tcp".to_string(), false, "no --outside address"),
            (format!("--transport tcp {to}"), true, "UDP alone"),
            (format!("--transport tls {to}"), false, "--tls-dir"),
        ] {
            let why = refusal(&line, changes_datagrams).unwrap_or_default();
            assert!(why.contains(says), "{line}: {why:?}");
        }
    }
}
