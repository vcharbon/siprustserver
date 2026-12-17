use super::*;
use crate::ReporterCfg;

const LABELS: &str = "stream=\"main\",shape=\"basic_call\"";

fn bytes(dialogs: u64, loss_facts: u64, departures: u64, call_wire: u64) -> JudgeBytes {
    JudgeBytes { dialogs, loss_facts, departures, call_wire }
}

/// Two calls' judge state renders on `/metrics` as the calls measured, the
/// bytes summed under each structure's `state` label, and the larger call's
/// total; a declared scenario with no call measured renders zeros.
#[test]
#[ignore = "slow lane: loadgen"]
fn judge_bytes_render_per_structure_with_the_largest_call() {
    let r = Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 0 });
    r.declare_scenarios(["basic_call", "long_call"]);
    r.record_judge_bytes("basic_call", bytes(1, 2, 3, 4));
    r.record_judge_bytes("basic_call", bytes(10, 20, 30, 40));
    let prom = r.render_prometheus();
    assert!(prom.contains(&format!("loadgen_judge_calls_total{{{LABELS}}} 2\n")), "{prom}");
    for (state, sum) in [("dialogs", 11), ("loss_facts", 22), ("departures", 33), ("call_wire", 44)]
    {
        let line = format!("loadgen_judge_held_bytes_total{{{LABELS},state=\"{state}\"}} {sum}\n");
        assert!(prom.contains(&line), "{line}: {prom}");
    }
    assert!(prom.contains(&format!("loadgen_judge_held_bytes_max{{{LABELS}}} 100\n")), "{prom}");
    let idle = "stream=\"main\",shape=\"long_call\"";
    assert!(prom.contains(&format!("loadgen_judge_calls_total{{{idle}}} 0\n")), "{prom}");
    assert!(prom.contains(&format!("loadgen_judge_held_bytes_max{{{idle}}} 0\n")), "{prom}");

    let tally = r.judge_tally("basic_call");
    assert_eq!(tally.mean(), 55.0, "the mean is the summed bytes over the calls");
    assert_eq!(r.judge_tally("long_call").mean(), 0.0, "no call measured");
}
