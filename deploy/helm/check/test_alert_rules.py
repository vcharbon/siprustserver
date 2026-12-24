"""The siprust chart's alert rules: how they render, that each fires on its
fault, and that a healthy cluster and a planned drain page no one."""
import re
import unittest

import yaml

from alert_rules import Case, defect_cases, lint, never_fired, rule_files, rules_of, run_cases
from charts import HELM_DIR, SIPRUST, find, kind_values, names, render

ON = [*kind_values(SIPRUST), "--set", "alerts.enabled=true"]
CATALOGUE = HELM_DIR.parents[1] / "crates" / "metric-contract" / "catalogue.names"

W0, W1 = 'pod="w0",instance="10.0.0.1:9091"', 'pod="w1",instance="10.0.0.2:9091"'
P0 = 'pod="p0",instance="10.0.1.1:9090"'
NS = 'namespace="sip-test"'
START, RUNNER = "process_start_time_seconds", "log_lines_dropped_total"


OLD = f"{RUNNER}{{{P0}}}"  # a process already scraped before the case starts


def histogram(name: str, labels: str, counts: dict[str, str]) -> dict[str, str]:
    """The bucket series of one histogram, and its count from `+Inf`."""
    out = {f'{name}_bucket{{{labels},le="{le}"}}': v for le, v in counts.items()}
    out[f"{name}_count{{{labels}}}"] = counts["+Inf"]
    return out


NODES = [
    Case("a process starts", {f"{START}{{{W0}}}": "0x80", f"{RUNNER}{{{W0}}}": "0x80"},
         {"1m": {"SiprustProcessStarted/info"}, "3m": set(), "12m": set()}),
    Case("a container restarts in its pod", {f"{START}{{{W0}}}": "0x39 600x80", f"{RUNNER}{{{W0}}}": "0x120"},
         {"9m": set(), "11m": {"SiprustProcessStarted/info", "SiprustProcessRestartedInPlace/warning"},
          "15m": {"SiprustProcessRestartedInPlace/warning"}, "21m": set()}),
    Case("a pod is replaced by one at a new address",
         {f"{START}{{{W0}}}": "0x39 stale", f"{RUNNER}{{{W0}}}": "0x39 stale",
          f"{START}{{{W1}}}": "_x40 600x80", f"{RUNNER}{{{W1}}}": "_x40 0x80"},
         {"11m": {"SiprustProcessStarted/info"}, "13m": set()}),
    Case("another program of the cluster starts", {f"{START}{{{W0}}}": "0x20"}, {"1m": set()}),
    Case("a worker loop stalls", {f'b2bua_loop_stalled{{{W0},loop="router"}}': "0x4 1x4 0x20"},
         {"1m": set(), "2m": {"SiprustLoopStalled/critical"}, "4m": set()}),
    Case("a receive shard stalls", {f"sip_proxy_recv_shards_stalled{{{P0}}}": "0x4 1x20"},
         {"1m": set(), "2m": {"SiprustProxyShardStalled/critical"}}),
    Case("no worker is alive", {f"sip_proxy_worker_pool_empty{{{P0}}}": "0x4 1x4 0x20"},
         {"1m": set(), "2m": {"SiprustWorkerPoolEmpty/critical"}, "4m": set()}),
    Case("a worker restarts within two minutes",
         {f'sip_proxy_worker_health{{{P0},worker="w0",state="dead"}}': "0x20 1x6 0x40"},
         {"5m": set(), "6m30s": set(), "8m": set()}),
    Case("a worker stays dead", {f'sip_proxy_worker_health{{{P0},worker="w0",state="dead"}}': "0x20 1x40"},
         {"6m": set(), "8m": {"SiprustWorkerDead/critical"}}),
    Case("a worker is dead in the first sample of a new scrape", {f'sip_proxy_worker_health{{{P0},worker="w0",state="dead"}}': "_x20 1x2 0x40"},
         {"5m15s": set(), "6m": set(), "8m": set()}),
    Case("a worker answers its probes late for the first time, then again",
         {f'sip_proxy_worker_slow_total{{{P0},worker="w0"}}': "_x21 1x39 2x60", OLD: "0x140"},
         {"5m": set(), "6m": {"SiprustWorkerSlow/warning"}, "12m": set(), "16m": {"SiprustWorkerSlow/warning"}, "22m": set()}),
    Case("the scrapes of a proxy resume, a worker was slow long ago",
         {f'sip_proxy_worker_slow_total{{{P0},worker="w0"}}': "1x20 _x64 1x60", OLD: "0x20 _x64 0x60", f"{START}{{{P0}}}": "-9000x20 _x64 -9000x60"},
         {"21m30s": set(), "25m": set()}),
    Case("a call has lost both its workers", {f'sip_proxy_no_target_dropped_total{{{P0},kind="in_dialog"}}': "0x20 6x60"},
         {"5m": set(), "6m": {"SiprustNoTargetDropped/warning"}, "9m": set()}),
    Case("the external link is cut", {f"sip_proxy_external_face_usable{{{P0}}}": "1x20 0x8 1x40"},
         {"5m": set(), "6m": {"SiprustExternalFaceUnusable/critical"}, "9m": set()}),
    Case("a node waits for its proxy to start", {f"route_guard_withdrawn{{{P0}}}": "1x1 0x20"},
         {"15s": set(), "1m": set()}),
    Case("a node stays out of the routers' tables", {f"route_guard_withdrawn{{{P0}}}": "0x4 1x20"},
         {"1m30s": set(), "2m": {"SiprustNodeWithdrawn/warning"}}),
    Case("the route guard cannot write", {f"route_guard_write_failures_total{{{P0}}}": "0x20 1x100"},
         {"5m": set(), "6m": {"SiprustRouteGuardWriteFailed/critical"}, "17m": set()}),
    Case("the proxy cannot write its route rank", {f"sip_proxy_route_rank_write_failures_total{{{P0}}}": "0x20 1+30x40"},
         {"5m": set(), "7m": set(), "12m": {"SiprustRouteRankWriteFailed/warning"}}),
    Case("one write of the route rank failed", {f"sip_proxy_route_rank_write_failures_total{{{P0}}}": "0x20 1x100"},
         {"6m": set(), "12m": set()}),
    Case("the endpoint watch is broken", {f"sip_proxy_discovery_watch_broken_since_seconds{{{P0}}}": "0x4 60x40"},
         {"2m": set(), "4m": {"SiprustDiscoveryBroken/warning"}}),
    Case("the proxy has no Kubernetes client", {f"sip_proxy_discovery_no_client{{{P0}}}": "1x40"},
         {"1m": set(), "3m": {"SiprustDiscoveryBroken/warning"}}),
    Case("the branch memo is full", {f"sip_proxy_branch_memo_evictions_total{{{P0}}}": "0x20 9x40"},
         {"5m": set(), "6m": {"SiprustBranchMemoEvicting/warning"}, "12m": set()}),
    Case("a worker reaches its CPU limit, and so does another program",
         {f'container_cpu_cfs_throttled_periods_total{{{NS},{W0},container=""}}': "0x20 0+3x4 12x40", f"{RUNNER}{{{NS},{W0}}}": "0x70",
          f'container_cpu_cfs_throttled_periods_total{{{NS},pod="grafana"}}': "0+3x70"},
         {"5m": set(), "6m": {"SiprustCpuThrottled/info"}, "8m": set()}),
    Case("a worker restarts in place on a host whose clock stepped long ago, then steps itself",
         {f"b2bua_clock_wall_divergence_ms{{{W0}}}": "5000x80 0x20 800x10", f"{START}{{{W0}}}": "-9000x80 1200x40",
          f"{RUNNER}{{{W0}}}": "0x140"},
         {"19m": set(), "23m": {"SiprustProcessRestartedInPlace/warning"},
          "26m": {"SiprustProcessRestartedInPlace/warning", "SiprustClockStep/warning"}}),
    Case("a host clock steps forward", {f"b2bua_clock_wall_divergence_ms{{{W0}}}": "3x4 5000x80"},
         {"1m": set(), "2m": {"SiprustClockStep/warning"}, "13m": set()}),
    Case("a host clock steps back", {f"b2bua_clock_wall_divergence_ms{{{W0}}}": "0x4 -60000x20"},
         {"1m": set(), "2m": {"SiprustClockStep/warning"}}),
    Case("a withdrawn worker drains, another stays",
         {f"b2bua_withdrawn_running{{{W0}}}": "0x4 1x4 stale", f"b2bua_withdrawn_running{{{W1}}}": "0x20 1x40"},
         {"3m": set(), "6m": set(), "8m": {"SiprustWithdrawnWorkerRuns/warning"}}),
]

ROUND_TRIP = "b2bua_repl_round_trip_seconds"
REPLICATION = [
    Case("a worker has no peer left", {f'b2bua_repl_serving_flows{{{W0},state="live"}}': "2x4 0x40"},
         {"2m": set(), "4m": {"SiprustNoLiveBackup/critical"}}),
    Case("a peer restarts within the two minutes",
         {f'b2bua_repl_serving_flows{{{W0},state="live"}}': "2x4 0x1 2x40",
          f'b2bua_repl_serving_flows{{{W0},state="down"}}': "0x4 2x1 0x40"},
         {"1m30s": set(), "4m": set()}),
    Case("a peer just started bootstraps, then the path between the workers is cut for one scrape",
         {f'b2bua_repl_serving_flows{{{W0},state="stale"}}': "0x4 2x1 0x9 2x0 0x20",
          f"b2bua_active_calls{{{W0}}}": "900x40", f"{START}{{{W0}}}": "-9000x40",
          f"b2bua_active_calls{{{W1}}}": "_x5 0x40", f"{START}{{{W1}}}": "_x5 60x40"},
         {"1m15s": set(), "1m30s": set(), "4m15s": {"SiprustReplicationStreamStale/warning"}, "4m30s": set()}),
    Case("a peer returns and bootstraps before its new process is scraped",
         {f'b2bua_repl_serving_flows{{{W0},state="down"}}': "0x19 2x0 0x20",
          f'b2bua_repl_serving_flows{{{W0},state="stale"}}': "0x20 2x0 0x20"}, {"5m": set(), "5m15s": set(), "5m30s": set()}),
    Case("a peer stays away", {f'b2bua_repl_serving_flows{{{W0},state="down"}}': "0x4 2x40"},
         {"1m15s": set(), "2m": {"SiprustReplicationStreamDown/warning"}}),
    Case("calls live without a backup", {f"b2bua_repl_calls_unbacked{{{W0}}}": "0x4 950x4 0x20"},
         {"1m": set(), "2m": {"SiprustCallsUnbacked/warning"}, "4m": set()}),
    Case("new calls start behind a slow backup",
         {f'b2bua_repl_new_calls_unbacked_total{{{W0},reason="backlog"}}': "0x20 40x40"},
         {"5m": set(), "6m": {"SiprustNewCallsUnbacked/warning"}, "8m": set()}),
    Case("new calls start with no other worker known",
         {f'b2bua_repl_new_calls_unbacked_total{{{W0},reason="none_named"}}': "0x20 40x40"},
         {"5m": set(), "6m": {"SiprustNewCallsUnbacked/warning"}, "8m": set()}),
    Case("a backup refuses copies", {f'b2bua_repl_backup_shed_total{{{W0},bound="calls"}}': "0x20 7x100"},
         {"5m": set(), "6m": {"SiprustBackupShed/critical"}, "17m": set()}),
    Case("the round trip is within half the cap",
         histogram(ROUND_TRIP, f'{W0},peer="w1"', {"0.05": "0+1000x60", "0.1": "0+1000x60", "+Inf": "0+1000x60"}),
         {"10m": set()}),
    Case("two effects in a hundred pass half the cap",
         histogram(ROUND_TRIP, f'{W0},peer="w1"', {"0.05": "0+980x60", "0.1": "0+1000x60", "+Inf": "0+1000x60"}),
         {"10m": {"SiprustReplicationSlow/warning"}}),
    Case("effects leave at the cap, others wait for no backup",
         {f'b2bua_repl_outbox_released_total{{{W0},reason="capped"}}': "0x20 30x40",
          f'b2bua_repl_outbox_released_total{{{W0},reason="applied"}}': "0+900x60",
          f'b2bua_repl_outbox_released_total{{{W0},reason="no_live_backup"}}': "0+90x60"},
         {"5m": set(), "6m": {"SiprustEffectsReleasedAtCap/info"}, "8m": set()}),
    Case("a bootstrap runs out of time", {f"b2bua_repl_bootstrap_stalled_total{{{W0}}}": "_x4 1x100", f"{START}{{{W0}}}": "_x4 60x100"},
         {"2m": {"SiprustBootstrapStalled/warning"}, "13m": set()}),
    Case("a peer dies", {f"b2bua_dead_verdicts_taken_total{{{W0}}}": "0x20 2x40"},
         {"5m": set(), "6m": {"SiprustWorkerLost/warning"}, "8m": set()}),
    Case("a worker takes calls over", {f"b2bua_repl_takeover_hydrated_total{{{W0}}}": "0x20 400x40"},
         {"5m": set(), "6m": {"SiprustCallsTakenOver/info"}, "8m": set()}),
    Case("a peer reads not ready for a rollout, then for good",
         {f"b2bua_repl_peers_pulled_not_ready{{{W0}}}": "0x20 1x6 0x20 1x40"},
         {"6m30s": set(), "12m": set(), "15m": {"SiprustPeerPulledNotReady/critical"}}),
    Case("a peer reads not ready in the first sample of a worker just replaced",
         {f"b2bua_repl_peers_pulled_not_ready{{{W0}}}": "_x20 1x2 0x40"}, {"5m15s": set(), "6m": set(), "8m": set()}),
    Case("one effect of fifty is slow on a quiet night",
         histogram(ROUND_TRIP, f'{W0},peer="w1"', {"0.05": "0x4 49x40", "0.1": "0x4 50x40", "+Inf": "0x4 50x40"}),
         {"2m": set(), "5m": set()}),
    Case("two owners served one call", {f"b2bua_repl_copies_diverged_total{{{W0}}}": "0x20 1x100"},
         {"5m": set(), "6m": {"SiprustCopiesDiverged/warning"}, "17m": set()}),
    Case("a backup's terminal is never reclaimed", {f"b2bua_repl_terminal_lost_total{{{W0}}}": "0x20 1x100"},
         {"5m": set(), "6m": {"SiprustTerminalLost/warning"}, "17m": set()}),
    Case("the copies of a lost peer end",
         {f'b2bua_repl_reap_read_dead_discharged_total{{{W0},kind="ghost"}}': "0x20 1x100"},
         {"5m": set(), "6m": {"SiprustReplicasDischarged/warning"}, "17m": set()}),
    # A drain: the peer takes the calls over, its streams drop while the pod is
    # replaced, the replaced endpoint reads not ready until its bootstrap ends.
    Case("a planned drain pages no one",
         {f"b2bua_repl_takeover_hydrated_total{{{W0}}}": "0x20 400x60",
          f'b2bua_repl_serving_flows{{{W0},state="live"}}': "2x20 0x1 2x60",
          f'b2bua_repl_serving_flows{{{W0},state="down"}}': "0x20 2x1 0x60",
          f"b2bua_repl_peers_pulled_not_ready{{{W0}}}": "0x20 1x4 0x60",
          f"b2bua_dead_verdicts_taken_total{{{W0}}}": "0x80",
          f"b2bua_repl_calls_unbacked{{{W0}}}": "0x80",
          f'b2bua_repl_outbox_released_total{{{W0},reason="stand_down"}}': "0x20 90x60"},
         {"5m30s": {"SiprustCallsTakenOver/info"}, "6m30s": {"SiprustCallsTakenOver/info"}, "9m": set()}),
]

HOLD, TURN = "b2bua_new_call_permit_hold_seconds", "b2bua_new_call_turn_wait_seconds"
SERVICE = [
    Case("a worker refuses new calls",
         {f'b2bua_new_calls_total{{{W0},outcome="rejected",reason="panic_elu",class="normal"}}': "0x20 8x40",
          f'b2bua_new_calls_total{{{W0},outcome="accepted",class="normal"}}': "0+100x60"},
         {"5m": set(), "6m": {"SiprustNewCallsRefused/warning"}, "8m": set()}),
    Case("callers earn their refusal, an operator cordons",
         {f'b2bua_new_calls_total{{{W0},outcome="rejected",reason="{r}",class="normal"}}': "0x20 3x40"
          for r in ("on_sight", "identity_in_use", "cordoned", "draining")}, {"6m": set()}),
    Case("no worker takes a call", {f'sip_proxy_rejects_total{{{P0},reason="no_target_available"}}': "0x20 8x40",
                                    f'sip_proxy_rejects_total{{{P0},reason="no_target_dropped"}}': "0+5x60"},
         {"5m": set(), "6m": {"SiprustNoWorkerForNewCalls/critical"}, "8m": set()}),
    Case("the proxy sheds at its intake", {f"sip_proxy_intake_shed_total{{{P0}}}": "0x20 8x40"},
         {"5m": set(), "6m": {"SiprustIntakeShed/warning"}, "8m": set()}),
    Case("four calls in a hundred wait over 100 ms for their turn",
         histogram(TURN, W0, {"0.1": "0+960x40", "0.25": "0+1000x40", "1": "0+1000x40", "+Inf": "0+1000x40"}),
         {"5m": {"SiprustNewCallsQueued/warning"}}),
    Case("one call of a quiet night waits for everything",
         {**histogram(HOLD, W0, {"0.1": "0x20 9x40", "0.25": "0x20 9x40", "1": "0x20 9x40", "+Inf": "0x20 10x40"}),
          **histogram(TURN, W0, {"0.1": "0x20 9x40", "0.25": "0x20 9x40", "1": "0x20 9x40", "+Inf": "0x20 10x40"}),
          f'b2bua_limiter_failures_total{{{W0},op="admit",cause="timeout"}}': "0x20 1x40",
          f'b2bua_limiter_requests_total{{{W0},op="admit"}}': "0x20 10x40"},
         {"5m15s": set(), "6m": set()}),
    Case("new calls arrive half as many again for two minutes",
         {f"sip_proxy_self_external_invites_admitted_total{{{P0}}}": "0+1500x60 92250+2250x8 110250+1500x20"},
         {"14m": set(), "16m30s": {"SiprustNewCallSurge/info"}, "19m": set()}),
    Case("three calls follow each other on a quiet night",
         {f"sip_proxy_self_external_invites_admitted_total{{{P0}}}": "0+1x60 63+3x8 87+1x20"}, {"16m30s": set()}),
    Case("the proxy's workers are over their rate",
         {f'sip_proxy_overload_rejections_total{{{P0},reason="bucket_empty"}}': "0x20 8x40"},
         {"5m": set(), "8m": set(),
          "6m": {"SiprustNewCallsRefusedByProxy/warning/sip_proxy_overload_rejections_total"}}),
    Case("the proxy is over its own rate",
         {f'sip_proxy_self_external_invites_rejected_total{{{P0},reason="proxy_overload_cps"}}': "0x20 8x40"},
         {"5m": set(), "8m": set(),
          "6m": {"SiprustNewCallsRefusedByProxy/warning/sip_proxy_self_external_invites_rejected_total"}}),
    Case("decisions are fast", histogram(HOLD, W0, {"0.1": "0+1000x40", "0.25": "0+1000x40", "1": "0+1000x40",
                                                    "+Inf": "0+1000x40"}), {"5m": set()}),
    Case("four decisions in a hundred take over 200 ms",
         histogram(HOLD, W0, {"0.1": "0+960x40", "0.25": "0+1000x40", "1": "0+1000x40", "+Inf": "0+1000x40"}),
         {"5m": {"SiprustNewCallsSlow/warning"}}),
    *[Case(f"two decisions in a thousand take over a second, the bound stored as {one}",
           histogram(HOLD, W0, {"0.1": "0+998x40", "0.25": "0+998x40", one: "0+998x40", "+Inf": "0+1000x40"}),
           {"5m": {"SiprustNewCallsHeld/warning"}}) for one in ("1", "1.0")],
    Case("a call pins a generation no node holds", {f"b2bua_config_generation_missing_total{{{W0}}}": "0x20 1x100"},
         {"5m": set(), "6m": {"SiprustConfigGenerationMissing/critical"}, "17m": set()}),
    Case("a call's queue overflows", {f"b2bua_dispatch_overflow_refused_total{{{W0}}}": "0x20 1x100"},
         {"5m": set(), "6m": {"SiprustCallOverflowRefused/warning"}, "17m": set()}),
    *[Case(f"{family} moves", {f"{family}{{{W0}}}": "0x20 50x60"},
           {"5m": set(), "6m": {f"SiprustDatagramsDropped/warning/{family}"}, "12m": set()})
      for family in ("b2bua_udp_kernel_rx_dropped_total", "b2bua_udp_tail_dropped_total",
                     "sip_proxy_udp_kernel_rx_dropped_total", "sip_proxy_udp_tail_dropped_total")],
    Case("five requests in a thousand are retransmitted, then one",
         {f'b2bua_txn_retransmits_total{{{W0},{NS}}}': "0+5x20 101+1x40",
          f'b2bua_requests_out_total{{{W0},{NS},method="INVITE"}}': "0+1000x60"},
         {"5m": {"SiprustSipRetransmissions/info"}, "9m": set()}),
    Case("one request of forty is retransmitted on a quiet night",
         {f'b2bua_txn_retransmits_total{{{W0},{NS}}}': "0x20 1x40", f'b2bua_requests_out_total{{{W0},{NS},method="BYE"}}': "0x20 40x40"},
         {"6m": set()}),
    Case("a party vanishes", {f'b2bua_repeat_give_ups_total{{{W0},obligation="ack-of-2xx"}}': "0x20 21x60"},
         {"5m": set(), "6m": {"SiprustDialogRepeatsGivenUp/info"}, "12m": set()}),
    Case("a call floods", {f"b2bua_txn_message_budget_trips_total{{{W0}}}": "0x20 1x60"},
         {"5m": set(), "6m": {"SiprustMessageBudgetTripped/warning"}, "12m": set()}),
    *[Case(f"two windows in a thousand take over half of the {kind} limit, the bound stored as {half}",
           histogram(f"b2bua_call_window_{kind}", W0, {half: "0+998x40", "+Inf": "0+1000x40"}),
           {"5m": {f"SiprustCallsNearAWindowLimit/warning/b2bua_call_window_{kind}"}})
      for kind, bound in (("messages", "100"), ("events", "1000")) for half in (bound, f"{bound}.0")],
    Case("a few calls take over half of the messages limit",
         histogram("b2bua_call_window_messages", W0, {"100": "0x20 96x40", "+Inf": "0x20 100x40"}), {"30m": set()}),
    Case("one limiter request in a thousand fails, then one in twenty",
         {f'b2bua_limiter_failures_total{{{W0},op="admit",cause="timeout"}}': "0+1x20 20+50x20",
          f'b2bua_limiter_requests_total{{{W0},op="admit"}}': "0+1000x40"},
         {"4m": set(), "8m": {"SiprustLimiterFailing/warning"}}),
    Case("the limiter breaker opens and leaves calls uncounted",
         {f"b2bua_limiter_breaker_open{{{W0}}}": "0x4 1x4 0x20", f"b2bua_limiter_uncounted_calls{{{W0}}}": "0x4 300x8 0x20"},
         {"1m": set(), "2m": {"SiprustLimiterBreakerOpen/critical", "SiprustCallsUncounted/info"},
          "3m": {"SiprustCallsUncounted/info"}, "5m": set()}),
    Case("an HTTP peer fails for the first time",
         {f'http_request_failures_total{{{W0},peer="limiter:8080",cause="refused"}}': "_x21 1x40", f"{RUNNER}{{{W0}}}": "0x60"},
         {"5m": set(), "6m": {"SiprustHttpPeerFailing/info"}, "8m": set()}),
    Case("a release waits past the lease", {f'b2bua_limiter_release_given_up_total{{{W0},reason="lease_expired"}}': "0x20 3x40"},
         {"5m": set(), "6m": {"SiprustLimiterReleaseGivenUp/info"}, "8m": set()}),
    Case("the counts of a lost worker lapse", {'limiter_lease_expired_holds_total{pod="l0",instance="10.0.2.1:9091"}': "0x20 34x40"},
         {"5m": set(), "6m": {"SiprustLimiterLeaseLapsed/info"}, "8m": set()}),
]

CDR = [
    Case("CDRs are lost", {f'b2bua_cdr_dropped_total{{{W0},reason="no_broker"}}': "0x20 1800x40"},
         {"5m": set(), "6m": {"SiprustCdrDropped/critical"}, "8m": set()}),
    Case("a worker has ended no call", {f"b2bua_cdr_broker_connected{{{W0}}}": "0x60",
                                        f'b2bua_cdr_broker_connects_total{{{W0},outcome="failed"}}': "0x60"}, {"10m": set()}),
    Case("the broker stays away", {f"b2bua_cdr_broker_connected{{{W0}}}": "1x20 0x60",
                                   f'b2bua_cdr_broker_connects_total{{{W0},outcome="failed"}}': "0x20 0+1x60",
                                   f'b2bua_cdr_broker_connects_total{{{W0},outcome="timed_out"}}': "0x80"},
         {"5m": set(), "7m": set(), "9m": {"SiprustCdrBrokerDown/warning"}}),
    Case("the broker's queue is full",
         {'rabbitmq_global_messages_dead_lettered_maxlen_total{pod="r0",dead_letter_strategy="disabled"}': "0x20 50x40"},
         {"5m": set(), "6m": {"SiprustCdrBrokerOverflow/critical"}, "12m": set()}),
    Case("a record cannot be read", {'cdr_parse_errors_total{pod="c0"}': "0x20 1x60"},
         {"5m": set(), "6m": {"SiprustCdrUnreadable/warning"}, "17m": set()}),
    Case("the broker takes records slowly", {f"b2bua_cdr_queue_oldest_age_ms{{{W0}}}": "4x4 2600x4 0x20"},
         {"1m": set(), "2m": {"SiprustCdrDelayed/warning"}, "4m": set()}),
    Case("the consumer reconnects, then stops", {f"cdr_amqp_consuming{{{W0}}}": "1x4 0x2 1x10 0x40"},
         {"1m45s": set(), "7m": {"SiprustCdrConsumerStopped/warning"}}),
]


def series_of(component: str, metric: str, pods: list[str]) -> dict[str, str]:
    return {f'{metric}{{{NS},pod="{component}{i}"}}': v for i, v in enumerate(pods)}


def presence(**changed: list[str]) -> dict[str, str]:
    """Two workers, two proxies, one limiter and one consumer, but for `changed`."""
    up = "1x60"
    counts = {"worker": [up, up], "proxy": [up, up], "limiter": [up], "consumer": [up], **changed}
    metrics = {"worker": "b2bua_active_calls", "proxy": "sip_proxy_external_face_usable",
               "limiter": "limiter_calls", "consumer": "cdr_amqp_consuming"}
    return {s: v for c, pods in counts.items() for s, v in series_of(c, metrics[c], pods).items()}


MISSING, MISSING_CONSUMER = {"SiprustMissing/critical"}, {"SiprustMissing/warning"}
PRESENCE = [
    Case("every component answers", presence(), {"10m": set()}),
    Case("a worker is replaced", presence(worker=["1x60", "1x20 stale _x1 1x40"]), {"6m": set(), "10m": set()}),
    Case("a worker is lost", presence(worker=["1x60", "1x20 stale"]), {"5m": set(), "7m": MISSING}),
    Case("both workers are lost, one after the other", presence(worker=["1x30 stale", "1x20 stale"]),
         {"7m": MISSING, "8m": MISSING, "10m": MISSING}),
    Case("a proxy is lost", presence(proxy=["1x60", "1x20 stale"]), {"5m": set(), "7m": MISSING}),
    Case("the limiter is lost", presence(limiter=["1x20 stale"]), {"5m": set(), "7m": MISSING}),
    Case("the consumer is lost", presence(consumer=["1x20 stale"]), {"5m": set(), "7m": MISSING_CONSUMER}),
    Case("another namespace's worker does not stand in",
         {**presence(worker=["1x60"]), 'b2bua_active_calls{namespace="other",pod="worker1"}': "1x60"},
         {"5m": MISSING}),
]


class Rules(unittest.TestCase):
    files: dict[str, str] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls.files = rule_files(render(SIPRUST, *ON), "siprust-alert-rules")

    def check(self, name: str, cases: list[Case]) -> None:
        rules = self.files[name]
        self.assertEqual(never_fired(rules, cases), set(), "an alert no case fires")
        report = run_cases(rules, cases)
        self.assertEqual(report, "", report)

    def test_promtool_accepts_every_file(self) -> None:
        report = lint(self.files)
        self.assertEqual(report, "", report)

    def test_a_defect_counter_fires_once_it_moves_and_on_a_first_sample_above_0(self) -> None:
        rules = self.files["siprust-defects.yaml"]
        for r in rules_of(rules):
            self.assertEqual(set(re.findall(r"\w+_total", r["expr"])), {r["labels"]["family"]})
        self.check("siprust-defects.yaml", defect_cases(rules))

    def test_every_defect_family_of_the_catalogue_has_its_rule(self) -> None:
        defect = re.compile(r"_panics_total$|_task_restarts_total$|_poisoned_lock_recoveries_total$|_store_reconciled_")
        exported = {line.split()[1] for line in CATALOGUE.read_text().splitlines()
                    if len(line.split()) > 1 and defect.search(line.split()[1])}
        ruled = {r["labels"]["family"] for r in rules_of(self.files["siprust-defects.yaml"])}
        self.assertGreater(len(exported), 20)
        self.assertEqual(exported - ruled, set())

    def test_a_counter_whose_rows_appear_late_is_read_from_its_first_sample(self) -> None:
        """`increase` misses the event that creates a row. A share or a percentile
        of many events does not depend on it."""
        many = {"b2bua_repl_round_trip_seconds", "b2bua_requests_out_total", "b2bua_txn_retransmits_total"}
        late = {f[1] for f in (line.split() for line in CATALOGUE.read_text().splitlines())
                if len(f) > 3 and f[3] != "fixed"} - many
        self.assertIn("sip_proxy_worker_slow_total", late)
        for rules in self.files.values():
            for r in rules_of(rules):
                for name in set(re.findall(r"(?:increase|rate)\((\w+)", r["expr"])) & late:
                    self.assertIn(f"{name} > 0 unless {name} offset", r["expr"], r["alert"])

    def test_the_node_rules(self) -> None:
        self.check("siprust-nodes.yaml", NODES)

    def test_the_replication_rules(self) -> None:
        self.check("siprust-replication.yaml", REPLICATION)

    def test_the_service_rules(self) -> None:
        self.check("siprust-service.yaml", SERVICE)

    def test_the_cdr_rules(self) -> None:
        self.check("siprust-cdr.yaml", CDR)

    def test_the_presence_rules(self) -> None:
        self.check("siprust-presence.yaml", PRESENCE)


class Render(unittest.TestCase):
    OBJECT = ("ConfigMap", "siprust-alert-rules")

    def test_the_rules_are_on_by_default_and_off_on_the_lab(self) -> None:
        values = yaml.safe_load((SIPRUST / "values.yaml").read_text())
        self.assertEqual(values["alerts"], {"enabled": True, "prometheusRule": False, "labels": {}})
        self.assertNotIn(self.OBJECT, names(render(SIPRUST, *kind_values(SIPRUST))))

    def test_a_prometheus_rule_holds_the_same_groups_as_the_config_map(self) -> None:
        files = rule_files(render(SIPRUST, *ON), self.OBJECT[1])
        docs = render(SIPRUST, *ON, "--set", "alerts.prometheusRule=true", "--set", "alerts.labels.release=prom")
        self.assertNotIn(self.OBJECT, names(docs))
        rule = find(docs, "PrometheusRule", self.OBJECT[1])
        self.assertEqual(rule["metadata"]["labels"]["release"], "prom")
        self.assertEqual(rule["spec"]["groups"],
                         [g for _, text in sorted(files.items()) for g in yaml.safe_load(text)["groups"]])

    def test_a_component_that_is_off_has_no_rule_that_would_miss_it(self) -> None:
        off = render(SIPRUST, *ON, "--set", "cdr.enabled=false", "--set", "callLimiter.enabled=false",
                     "--set", "worker.replication.enabled=false")
        files = rule_files(off, self.OBJECT[1])
        self.assertNotIn("siprust-cdr.yaml", files)
        self.assertNotIn("siprust-replication.yaml", files)
        missing = {r["labels"]["component"] for r in rules_of(files["siprust-presence.yaml"])}
        self.assertEqual(missing, {"worker", "front proxy"})

    def test_the_expected_workers_follow_the_replicas(self) -> None:
        files = rule_files(render(SIPRUST, *ON, "--set", "worker.replicas=3"), self.OBJECT[1])
        report = run_cases(files["siprust-presence.yaml"], [
            Case("two of three workers", presence(), {"10m": MISSING}),
            Case("three workers", presence(worker=["1x60"] * 3), {"10m": set()})])
        self.assertEqual(report, "", report)


if __name__ == "__main__":
    unittest.main()
