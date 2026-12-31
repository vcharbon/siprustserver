//! `connections-lab proxy`, `connections-lab worker`: the lab's two processes, their
//! settings in the environment ([`connections_lab::settings`] and the stock runners').
//! `connections-lab certificates <dir> <name>...`: the certificates they read.
//! `connections-lab node --dir <dir> --inside <ip:port> --trunk <ip:port> ...`: one node of
//! two homes ([`connections_lab::node`]), which prints `serving` once it takes calls.

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use b2bua_runner_kit::{env_or, split_host_port, ConfigCheck, RunnerEnv};
use clap::Parser;
use connections_lab::node::{Callee, Places, Sends};
use connections_lab::{certificates, proxy, settings, worker};
use sip_clock::Clock;
use sip_message::Transport;
use sip_proxy_runner::config::ProxyConfig;

#[derive(Parser)]
#[command(about = "The HA lab's proxy and worker with peers on TCP and TLS")]
enum Verb {
    Proxy,
    Worker,
    Certificates { dir: PathBuf, names: Vec<String> },
    Node(Node),
}

/// A node between a party on the trunk, `alice`, and one inside, `bob`: it sends each the
/// calls of the other.
#[derive(clap::Args)]
struct Node {
    /// The certificates: `node.example`'s, and the authority that vouches for `alice`.
    #[arg(long)]
    dir: PathBuf,
    /// Its home over UDP.
    #[arg(long)]
    inside: SocketAddr,
    /// Its home over TLS, or over TCP with `--plain`.
    #[arg(long)]
    trunk: SocketAddr,
    #[arg(long)]
    plain: bool,
    /// Its home over TCP for `bob`, who is on UDP where this is absent.
    #[arg(long)]
    peers: Option<SocketAddr>,
    #[arg(long)]
    alice: SocketAddr,
    #[arg(long)]
    bob: SocketAddr,
    #[arg(long)]
    metrics: SocketAddr,
}

fn stated(variable: &str) -> Option<String> {
    std::env::var(variable).ok()
}

fn clock() -> Result<Clock, String> {
    #[expect(clippy::disallowed_methods, reason = "the process's one clock")]
    Clock::checked_system().map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    match Verb::parse() {
        Verb::Proxy => sip_proxy_runner::runtime::block_on(
            "connections-lab-proxy",
            logged("connections-lab-proxy", serve_proxy()),
        ),
        Verb::Worker => b2bua_runner_kit::runtime::block_on(
            "connections-lab-worker",
            logged("connections-lab-worker", serve_worker()),
        ),
        Verb::Node(node) => b2bua_runner_kit::runtime::block_on(
            "connections-lab-node",
            logged("connections-lab-node", serve_node(node)),
        ),
        Verb::Certificates { dir, names } => {
            match clock().and_then(|clock| certificates::write(&dir, &names, &clock)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(why) => {
                    eprintln!("connections-lab: {why}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// `serving` under the process's log, a refused boot logged once.
async fn logged(
    name: &'static str,
    serving: impl std::future::Future<Output = Result<ExitCode, String>>,
) -> ExitCode {
    let _observe = match observe::init_production(name) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("{name} FATAL: {e}");
            return ExitCode::FAILURE;
        }
    };
    serving.await.unwrap_or_else(|refusal| {
        tracing::error!(error = %refusal, "refusing to start");
        ExitCode::FAILURE
    })
}

async fn serve_proxy() -> Result<ExitCode, String> {
    let faces = proxy::faces(&stated, &clock()?)?;
    let code = sip_proxy_runner::serve::run(ProxyConfig::from_env()?, faces).await?;
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

async fn serve_worker() -> Result<ExitCode, String> {
    let mut env = RunnerEnv::from_env()?;
    let connections = worker::behind(&mut env, &stated)?;
    let base = env.bind_with("connections-lab-worker", &connections).await?;
    let (host, port) = split_host_port(&env_or("B2BUA_DEST", "127.0.0.1:5070"));
    let port_after = settings::callee_port_after(&stated)?;
    let callee = worker::Callee { peer: settings::callee(&stated), host, port, port_after };
    let engine = worker::routing(callee);
    let mut deps = base.deps(Arc::new(engine), base.cdr_sink_from_env()?).await;
    deps.replication = base.replication_setup_from_env().await?;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new())?;
    let _probe =
        base.spawn_probe_server(&core, Some(Arc::new(jemalloc_stats::prometheus_text)), None).await;
    base.spawn_gauge_sampler(&core);
    Ok(base.run_until_shutdown(&core).await)
}

async fn serve_node(stated: Node) -> Result<ExitCode, String> {
    let trunks = if stated.plain { Transport::Tcp } else { Transport::Tls };
    let inside = if stated.peers.is_some() { Transport::Tcp } else { Transport::Udp };
    let places = ManuallyDrop::new(Places {
        dir: stated.dir,
        udp: stated.inside,
        tls: stated.trunk,
        trunks,
        peers: stated.peers,
        parties: [stated.alice, stated.bob, stated.bob],
        probes: [stated.metrics, stated.metrics],
    });
    let sends = Sends {
        from_udp: Callee { party: "alice", over: trunks },
        from_tls: Callee { party: "bob", over: inside },
    };
    let (base, core) = places.node(sends, false).await;
    println!("serving");
    Ok(base.run_until_shutdown(&core).await)
}
