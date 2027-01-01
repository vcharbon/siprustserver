//! The reusable `loadgen` CLI application: arg parsing, load-profile
//! precedence, mix resolution, mux/driver wiring, the metrics socket and the
//! report writer, behind the [`Product`] seam. A product binary supplies its
//! name, its own flags and the [`ShapeRegistry`](crate::ShapeRegistry) they select, and calls
//! [`main`]; it adds no wiring of its own (see [`product`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use scenario_harness::realcall::RunStop;
use sip_clock::Clock;
use tokio::signal::unix::{signal, SignalKind};

use crate::case::CaseLoader;
use crate::outcome::OutcomeSink;
use crate::{
    serve_metrics, CallConfig, CallTuning, Correlation, Driver, DriverCfg, EgressPolicy,
    EndpointSpec, LoadRunMeta, MetricsSurface, MuxCore, MuxTransport, RateHandle, Reporter,
    ReporterCfg, Role, ScenarioInputs,
};

mod args;
mod mix;
mod over;
pub mod product;
mod view;

pub use args::Args;
use args::{base_tuning, correlation, endpoint_config, outcome_sink};
pub use mix::check_from_user_mix;
use mix::{resolve_mix, Mix};
pub use over::{Over, OverArgs, PartyOver, CONNECTIONS_FILE};
pub use product::{command, main, parse_from, NoFlags, Product, RunLayout, Shipped};
use view::RunView;

/// The file of `--out-dir` that holds the `/metrics` body as the run ended.
pub const FINAL_METRICS_FILE: &str = "metrics.prom";

/// The per-call settings `args` state, toward `via` under `egress`.
fn call_config(args: &Args, via: SocketAddr, egress: EgressPolicy) -> CallConfig {
    CallConfig {
        via,
        egress,
        options_hold: Duration::from_secs(args.options_hold),
        options_cadence: Duration::from_secs(args.options_cadence),
        ring_delay: Duration::from_millis(args.ring_delay_ms),
        talk_time: Duration::from_millis(args.talk_time_ms),
        reinvite_gap: Duration::from_millis(args.reinvite_gap_ms),
        long_hold: Duration::from_secs(args.long_hold_secs),
        teardown_quiesce: Duration::from_millis(250),
        final_wait: args.final_wait_ms.map(Duration::from_millis),
    }
}

/// SIGUSR1 drains the run, as `POST /drain` does: no new call, the calls in
/// flight end, then the run finishes as at its duration.
fn drain_on_usr1(rate: RateHandle) -> std::io::Result<()> {
    let mut usr1 = signal(SignalKind::user_defined1())?;
    tokio::spawn(async move {
        if usr1.recv().await.is_some() {
            rate.drain();
        }
    });
    Ok(())
}

/// SIGTERM or SIGINT stops the run: no new call, each call in flight ended
/// by CANCEL or BYE, then the run finishes as at its duration, its linger
/// left out. A second one ends the process at once.
fn stop_on_term(rate: RateHandle, stop: RunStop) -> std::io::Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::spawn(async move {
        let mut asked = false;
        loop {
            let code = tokio::select! {
                Some(()) = term.recv() => 143,
                Some(()) = int.recv() => 130,
                else => return,
            };
            if asked {
                std::process::exit(code);
            }
            asked = true;
            rate.drain();
            stop.stop();
        }
    });
    Ok(())
}

/// What the signals do to the run: [`drain_on_usr1`], [`stop_on_term`].
fn on_signals(rate: &RateHandle, stop: &RunStop) -> std::io::Result<()> {
    drain_on_usr1(rate.clone())?;
    stop_on_term(rate.clone(), stop.clone())
}

/// Keep the sockets open for `seconds` after the run, or until it is stopped.
async fn linger(name: &str, seconds: u64, stop: &RunStop) {
    eprintln!("[{name}] lingering {seconds} s, the sockets open");
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(seconds)) => {}
        _ = stop.stopped() => {}
    }
}

/// The parties of `roles`, alice, bob and charlie, bound on `fabric`: a port-0 request
/// takes the address it resolved to.
async fn bind(
    fabric: &over::Fabric,
    roles: [(&str, SocketAddr); 3],
    correlation: Correlation,
    sample_cap: u32,
    recv_timeout: Duration,
    clock: &Clock,
) -> std::io::Result<Arc<MuxTransport>> {
    let [uac, uas, refer] = roles.map(|(_, addr)| addr);
    let core = MuxCore::bind_on(
        &*fabric.network,
        vec![
            EndpointSpec { addr: uac, role: Role::Caller },
            EndpointSpec { addr: uas, role: Role::Callee },
            EndpointSpec { addr: refer, role: Role::Callee },
        ],
        correlation.clone(),
        256,
        sample_cap as usize,
        recv_timeout,
        clock.clone(),
    )
    .await?;
    let bound = |requested| core.local_addr(requested).expect("every role's address is bound");
    Ok(Arc::new(MuxTransport {
        uac_addr: bound(uac),
        uas_addr: bound(uas),
        refer_addr: bound(refer),
        core: core.clone(),
        correlation,
        recv_timeout,
        clock: clock.clone(),
    }))
}

/// Run the complete loadgen application for `product`: its `flags` and the
/// loadgen `args` parsed (and configured) by [`main`]. The registry is the
/// product's, built once the endpoint layout is resolved; a registry the
/// product cannot build fails the run before any socket is bound.
pub async fn run<P: Product>(product: &P, flags: &P::Flags, args: Args) -> std::io::Result<()> {
    // Per-run scenario inputs (SUT auth data, not topology): consumed at
    // scenario CONSTRUCTION (e.g. the refer scenarios' `refer_key`).
    let inputs = ScenarioInputs { refer_key: args.refer_key.clone() };
    // The optional LoadProfile: its fields are DEFAULTS, overridden by any
    // explicitly-passed CLI flag (see `Args::explicit`). Absent = flag-only
    // behaviour, byte-for-byte.
    let profile = args
        .load_profile
        .as_deref()
        .map(|p| {
            e2e_model::load_load_profile(p)
                .unwrap_or_else(|e| panic!("--load-profile {}: {e}", p.display()))
        })
        .unwrap_or_default();

    // Resolve each profile-overridable scalar: explicit flag wins, else profile.
    let cps = if args.explicit("cps") { args.cps } else { profile.cps };
    let duration = if args.explicit("duration") { args.duration } else { profile.duration_secs };
    let max_in_flight =
        if args.explicit("max_in_flight") { args.max_in_flight } else { profile.max_in_flight };
    let overload_reject = if args.explicit("overload_reject") {
        args.overload_reject
    } else {
        profile.overload_reject
    };
    let sample_cap = if args.explicit("sample_cap") { args.sample_cap } else { profile.sample_cap };
    let background_record_every = if args.explicit("background_record_every") {
        args.background_record_every
    } else {
        profile.background_record_every
    };
    let report_interval_secs = if args.explicit("report_interval_secs") {
        args.report_interval_secs
    } else {
        profile.report_interval_secs
    };
    // The recv timeout feeds the FLAG-synthesized endpoint config only (an authored
    // `--endpoint-config` carries its own `recvTimeoutMs`, which stays the source of
    // truth for the environment axis).
    let recv_timeout_ms = if args.explicit("recv_timeout_ms") {
        args.recv_timeout_ms
    } else {
        profile.recv_timeout_ms
    };

    // ONE process-wide monotonic-anchored clock, created here and shared with the
    // mux and every per-call binder — so all call timelines ride a single axis
    // (and loadgen reads no raw SystemTime on its own timeline). See `sip_clock::Clock`.
    let clock = Clock::system();

    // Per-run RNG seed off the shared clock (varies per run; no raw SystemTime).
    // Also seeds the Test-case binding resolvers (`${rand:N}` + random pool walk).
    let seed = (clock.now_ms() as u64).max(1);

    let base_tuning = base_tuning(&args, &profile);
    // The shared Check-set store a case's `checkSets` resolve against (the
    // same directory the e2e runner reads; missing dir = empty store).
    let check_sets = e2e_model::load_check_sets(&args.check_sets_dir)
        .unwrap_or_else(|e| panic!("--check-sets-dir {}: {e}", args.check_sets_dir.display()));
    // The ONE environment-axis document (authored file or flag-synthesized):
    // endpoint binds + SUT ingress + recv bound + egress policy.
    let endpoint = endpoint_config(&args, recv_timeout_ms);
    let layout = RunLayout {
        endpoint: &endpoint,
        lossy: mix::loses_copies(&args, &profile, base_tuning),
        echoes: base_tuning.faults.echo_rate > 0.0,
    };
    let registry = product
        .registry(flags, &layout)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let beside = product.beside(flags).map_err(std::io::Error::other)?;
    let faults = product.faults(flags).map_err(std::io::Error::other)?;
    if args.list_shapes {
        registry.iter().filter(|d| d.load.is_some()).for_each(|d| println!("{}", d.id));
        return Ok(());
    }
    let mut cases = CaseLoader::new(&check_sets, seed);
    let Mix { entries: scenarios, tuning } =
        resolve_mix(&args, &profile, &registry, &inputs, base_tuning, &mut cases);

    let correlation = correlation(&args).unwrap_or_else(|e| panic!("{e}"));
    check_from_user_mix(&correlation, &scenarios).unwrap_or_else(|e| panic!("{e}"));
    let name = product.name();
    let mix_ids: Vec<&str> = scenarios.iter().map(|e| e.id).collect();

    let (uac, uas, refer) =
        (endpoint.addr("alice"), endpoint.addr("bob"), endpoint.addr("charlie"));
    let via = endpoint.addr("lb");
    let recv_timeout = endpoint.recv_timeout();

    let changes_datagrams =
        base_tuning.changes_datagrams() || tuning.values().any(CallTuning::changes_datagrams);
    let roles = [("alice", uac), ("bob", uas), ("charlie", refer)];
    let fabric = over::fabric(&args.over, &roles, via, changes_datagrams, &clock)?;
    let egress = fabric.pinned(endpoint.egress_policy());
    let transport = bind(&fabric, roles, correlation, sample_cap, recv_timeout, &clock).await?;
    let core = transport.core.clone();
    let uas = transport.uas_addr;

    let reporter = Arc::new(Reporter::new(ReporterCfg {
        sample_cap,
        // 1 = full recording (every call); the default (64) keeps the converging
        // background sampling gate.
        background_record_every,
    }));
    reporter.set_stream(&args.stream);
    core.set_stream(&args.stream);

    let cfg = DriverCfg {
        cps,
        duration: Duration::from_secs(duration),
        max_in_flight,
        seed,
        call: call_config(&args, via, egress.clone()),
        default_tuning: base_tuning,
        tuning,
        overload_reject,
    };

    reporter.declare_scenarios(scenarios.iter().map(|entry| entry.id));
    let outcomes =
        outcome_sink(&args, name, clock.now_ms())?.with_connections(fabric.parties(&roles));
    let outcomes = Arc::new(outcomes);
    let driver =
        Driver::new(cfg, scenarios, reporter.clone(), transport).with_outcomes(outcomes.clone());
    let driver = beside.into_iter().fold(driver, Driver::with_beside);
    let driver = faults.into_iter().fold(driver, Driver::with_call_faults);
    // The live rate handle (seeded from `--cps` / the profile): `POST /rate`
    // re-targets it and the governor re-anchors its grid; exported as the
    // `loadgen_target_cps` gauge.
    let rate = driver.rate_handle();
    let stop = driver.stop_handle();
    on_signals(&rate, &stop)?;

    // The run as its report states it: the index every report page renders
    // from, built from the reporter, the mux, the rate and the outcome sink.
    let started_ms = clock.now_ms();
    let view = Arc::new(RunView {
        reporter: reporter.clone(),
        core: core.clone(),
        rate: rate.clone(),
        outcomes: outcomes.clone(),
        connections: fabric.log(),
        clock: clock.clone(),
        meta: LoadRunMeta {
            started_ms,
            finished_ms: started_ms,
            finished: false,
            target: via.to_string(),
            system_addresses: args.system_addresses.iter().map(SocketAddr::to_string).collect(),
            cps,
            duration_secs: duration,
            max_in_flight: max_in_flight as u64,
            egress: Some(egress_label(&egress)),
            profile: profile.description.clone(),
            command_line: args.command_line.clone(),
            sampling: None,
        },
    });

    // The metrics socket: the reporter's and the mux's series, the current
    // rate target and a process-memory canary (RSS) on `/metrics`, and the
    // live report page on `/`.
    let (metrics_reporter, metrics_core) = (reporter.clone(), core.clone());
    let (metrics_rate, metrics_outcomes) = (rate.clone(), outcomes.clone());
    let surface = MetricsSurface {
        metrics: Arc::new(move || {
            metrics_body(&metrics_reporter, &metrics_core, &metrics_rate, &metrics_outcomes)
        }),
        rate: Some(rate.clone()),
        report: Some(view.live_report()),
    };
    let metrics_addr = args.metrics_addr;
    tokio::spawn(async move {
        if let Err(e) = serve_metrics(metrics_addr, surface).await {
            eprintln!("[{name}] /metrics server stopped: {e}");
        }
    });

    // Periodically snapshot the on-disk report so it is browsable mid-run
    // (`finished: false`). The handle is aborted and awaited before the final
    // write below (see `Reporter::spawn_snapshots`).
    let snapshots = (report_interval_secs > 0).then(|| {
        let snap_view = view.clone();
        reporter.spawn_snapshots(
            args.out_dir.clone(),
            Duration::from_secs(report_interval_secs),
            move || snap_view.index(false),
        )
    });
    let ticker = view.spawn_ticker(name);

    eprintln!(
        "[{name}] {cps} cps for {duration}s, max_in_flight={max_in_flight}, target={via}, uas={uas}, egress={egress:?}, shapes={:?}, /metrics on {}",
        mix_ids,
        args.metrics_addr
    );
    eprintln!("[{name}] live report: http://{}/", args.metrics_addr);
    fabric.connected(&core).await?;
    driver.run().await;

    // Stop the snapshot task BEFORE the final write: aborting and awaiting the
    // handle guarantees no `finished:false` snapshot lands after (or interleaves
    // with) the `finished:true` index. The ticker stops before the last window
    // closes, so the series ends at the run's end.
    if let Some(snap) = snapshots {
        snap.abort();
        let _ = snap.await;
    }
    ticker.abort();
    let _ = ticker.await;
    reporter.tick(core.stats().late_answered.load(std::sync::atomic::Ordering::Relaxed));
    reporter.write_report(&args.out_dir, &view.index(true))?;
    outcomes.close();
    fabric.write_log(&args.out_dir, &core)?;
    // The final `/metrics` body, for whoever reads the run's counters once the
    // process is gone.
    std::fs::write(
        args.out_dir.join(FINAL_METRICS_FILE),
        metrics_body(&reporter, &core, &rate, &outcomes),
    )?;
    eprintln!(
        "[{name}] done: {} offered: {} records, {} not placed, {} generator failures{}{}{}; \
         registry_size={}; report at {}",
        outcomes.offered_total(),
        outcomes.records_written(),
        outcomes.not_placed_total(),
        outcomes.generator_failures_total(),
        if outcomes.reconciles() { "" } else { " (UNACCOUNTED calls)" },
        lost_messages(&outcomes),
        refused_connections(&view),
        core.registry_size(),
        args.out_dir.display()
    );
    println!("{}", reporter.render_prometheus());
    println!("{}", core.render_prometheus());
    if args.linger_s > 0 {
        linger(name, args.linger_s, &stop).await;
    }
    Ok(())
}

/// The lines the run's message log lost, as the run's last line states them;
/// empty when it lost none or the run keeps no log.
fn lost_messages(outcomes: &OutcomeSink) -> String {
    match outcomes.messages.as_ref().map_or(0, |log| log.dropped()) {
        0 => String::new(),
        n => format!(", {n} message log lines LOST"),
    }
}

/// The connections that came to carry no SIP, as the run's last line states them: those the
/// system opened to a party that does not listen, those not secured, those not in time, those
/// this side did not take for a limit of its own, and its attempts to take one with no descriptor left. Empty
/// when there is none.
fn refused_connections(view: &RunView) -> String {
    let told = [
        (view.refused_connections(), "connections REFUSED by a party that does not listen"),
        (view.unsecured_connections(), "connections of the system NOT SECURED"),
        (view.slow_connections(), "connections NOT SECURED IN TIME, either side being slow"),
        (view.core.turned_away(), "connections TURNED AWAY by a limit of the generator's own"),
        (view.core.accept_failures(), "FAILED attempts to take a connection, no descriptor left"),
    ];
    let told = told.into_iter().filter(|(count, _)| *count > 0);
    told.map(|(count, what)| format!(", {count} {what}")).collect()
}

/// A short, stable label for the run's egress policy (the `meta.egress` field of
/// the machine-readable index): `transparent` / `api-call-pin` / `registrar-aor`.
fn egress_label(egress: &crate::EgressPolicy) -> String {
    use crate::EgressPolicy;
    match egress {
        EgressPolicy::Transparent => "transparent".to_string(),
        EgressPolicy::ApiCallPin | EgressPolicy::ApiCallPinOver(_) => "api-call-pin".to_string(),
        EgressPolicy::RegistrarAor { domain } => format!("registrar-aor:{domain}"),
    }
}

/// The `/metrics` body, every family of [`crate::CATALOGUE`]: the
/// reporter's series, the mux's, the offered-rate target
/// (what `POST /rate` last set, `0` while paused) and a process
/// resident-memory canary — the load generator holds per-call recording
/// buffers while full recording is on, so the loadgen dashboard watches it
/// to catch a recording-memory blow-up early.
pub fn metrics_body(
    reporter: &Reporter,
    core: &MuxCore,
    rate: &RateHandle,
    outcomes: &OutcomeSink,
) -> String {
    let stream = reporter.stream();
    let mut out = reporter.render_prometheus();
    out.push_str(&core.render_prometheus());
    crate::catalogue::TARGET_CPS.render_rows(&mut out, [([stream.as_str()], rate.cps())]);
    let rss = resident_memory_bytes().map_or("NaN".to_string(), |b| b.to_string());
    crate::catalogue::PROCESS_RESIDENT_MEMORY.render_rows(&mut out, [([stream.as_str()], rss)]);
    outcomes.render_prometheus(&mut out);
    out
}

/// The process's resident memory from `/proc/self/statm` (field 2 =
/// resident pages × page size); `None` off Linux or if unreadable.
fn resident_memory_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).map(|w| w.to_string()))
        .and_then(|pages| pages.parse::<u64>().ok())
        .map(|pages| pages.saturating_mul(4096))
}

#[cfg(test)]
mod tests;
