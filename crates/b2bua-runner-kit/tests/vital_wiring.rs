//! A runner's own vital task ends its worker: `run_until_shutdown_with_vital`
//! watches it beside the worker's loops, and its end is the worker's exit
//! non-zero, as the end of one of the worker's own vital tasks. Its own
//! target: it sets the process environment and installs the signal
//! handlers. Real sockets, the task ended before the serve starts.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua_runner_kit::{ConfigCheck, RunnerEnv};

/// The one test of this target: it sets the environment before any thread
/// reads it.
#[tokio::test]
async fn a_runners_vital_task_that_ends_exits_the_worker_non_zero() {
    for (key, value) in [
        ("B2BUA_LISTEN", "127.0.0.1:0"),
        ("B2BUA_METRICS", "127.0.0.1:0"),
        ("B2BUA_ADVERTISE", "127.0.0.1:5060"),
        ("B2BUA_ADMIN", "127.0.0.1:0"),
        ("B2BUA_MODE", "standalone"),
    ] {
        std::env::set_var(key, value);
    }
    let env = RunnerEnv::from_env().expect("the environment reads");
    let base = env.bind("vital-wiring").await.expect("bound");
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 9));
    let deps = base.deps(decision, None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    let task = tokio::spawn(async {});
    let handle = task.abort_handle();
    task.await.expect("the task ran");
    let serve = base.run_until_shutdown_with_vital(&core, "runner_task", handle);
    let code = tokio::time::timeout(Duration::from_secs(10), serve).await;
    assert_eq!(code, Ok(ExitCode::FAILURE), "the ended task stops the worker");
    assert!(core.readiness().is_draining(), "it reads draining on its way out");
}
