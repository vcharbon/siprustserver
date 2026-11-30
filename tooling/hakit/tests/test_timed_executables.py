"""The held pod and node faults (lib/timed.sh, cpu_starve, node_stop) against
fake `kubectl` and `docker`: applied and proven, undone and proven twice, a
replaced pod left alone, and a read that fails never taken for "gone"."""

from __future__ import annotations

import json
from pathlib import Path

from hakit.jsonval import as_obj

from exe_kit import Rule, Sandbox, facts, failed, keep_ip_rule, kubelet_ip_rule, live, pod_rules

LIMITER = live("app=call-limiter", "l-0 u0 n1 True\n")
FREEZE_WRITE = "docker exec n1 sh -c echo {} > '/sys/fs/cgroup/kubepods/pod1/cgroup.freeze'"


def freeze_heal(tmp_path: Path, uid: str = "u0", frozen: str | list[str] = "0") -> Sandbox:
    sb = Sandbox(tmp_path, "pod_freeze")
    sb.state("targets", "l-0 u0 n1\n")
    sb.state("restarts_before", '{"l-0": 0}')
    sb.rules(*pod_rules("l-0", "n1", uid, frozen=frozen))
    return sb


def test_freeze_freezes_the_pod_level_cgroup_and_proves_it(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze")
    sb.rules(LIMITER, *pod_rules("l-0", "n1", "u0", frozen="1"))
    f = facts(sb.run("inject"))
    assert sb.index(FREEZE_WRITE.format(1)) >= 0
    assert f["pods"] == ["l-0"] and f["restarts_before"] == {"l-0": 0}


def test_freeze_inject_fails_when_the_freeze_does_not_take(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze")
    sb.rules(LIMITER, *pod_rules("l-0", "n1", "u0", frozen="0"))
    failed(sb.run("inject"), "pf_freeze on l-0 failed")


def test_freeze_heal_thaws_the_same_pod_twice_and_proves_it_thawed(tmp_path: Path) -> None:
    sb = freeze_heal(tmp_path)
    f = facts(sb.run("heal"))
    assert len(sb.lines(FREEZE_WRITE.format(0))) == 2  # the heal and its re-check a second later
    assert f["pods"] == {"l-0": {"state": "healed", "restarts": 0, "terminated_since_applied": None}}


def test_freeze_heal_fails_when_the_pod_stays_frozen(tmp_path: Path) -> None:
    failed(freeze_heal(tmp_path, frozen="1").run("heal"), "pf_thaw on l-0 failed")


def test_freeze_heal_leaves_a_replaced_pod_alone(tmp_path: Path) -> None:
    sb = freeze_heal(tmp_path, uid="u7")
    f = facts(sb.run("heal"))
    assert sb.index("cgroup.freeze") == -1
    assert f["pods"] == {"l-0": {"state": "replaced", "restarts": None, "terminated_since_applied": None}}


def test_freeze_heal_fails_when_the_pod_cannot_be_read(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze")
    sb.state("targets", "l-0 u0 n1\n")
    sb.rules(Rule(r"get pod l-0 --ignore-not-found -o jsonpath=\{\.metadata\.uid\}$", rc=1))
    res = sb.run("heal")
    assert res.returncode == 1 and "unscripted" not in res.stderr and res.stdout == ""


def test_tcp_reset_heal_deletes_every_reset_rule_and_proves_none_left(tmp_path: Path) -> None:
    rule = "-A INPUT -p tcp -m tcp --dport 8080 -m comment --comment hakit-reject -j REJECT --reject-with tcp-reset"
    sb = Sandbox(tmp_path, "tcp_reset")
    sb.state("targets", "l-0 u0 n1\n")
    sb.rules(
        Rule(r"nsenter -t 111 -n -- iptables -D INPUT -p tcp -m tcp --dport 8080 -m comment --comment hakit-reject"),
        *pod_rules("l-0", "n1", "u0", iptables=[f"-P INPUT ACCEPT\n{rule}\n", "-P INPUT ACCEPT\n"]),
    )
    f = facts(sb.run("heal"))
    assert len(sb.lines("iptables -D INPUT")) == 1
    assert f["pods"] == {"l-0": {"state": "healed", "restarts": None, "terminated_since_applied": None}}


def test_a_netns_fault_refuses_a_host_network_pod_unless_allowed(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "net_delay")
    sb.rules(LIMITER, *pod_rules("l-0", "n1", "u0", host_network="true"))
    failed(sb.run("inject"), "l-0 is a host-network pod")
    assert sb.index(" tc qdisc replace") == -1
    allowed = Sandbox(tmp_path, "net_delay", allow_host_network="true")
    allowed.rules(LIMITER, Rule(r"tc qdisc replace dev eth0 root netem delay 300ms$"),
                  *pod_rules("l-0", "n1", "u0", host_network="true", qdisc="qdisc netem 8001: root"))
    facts(allowed.run("inject"))


def test_sip_loss_impairs_only_the_sip_port(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "sip_loss", loss_pct="7", duplicate_pct="3", delay_ms="40")
    sb.rules(live("app=b2bua-worker", "w-0 u0 n1 True\n"), Rule(r"tc qdisc replace"), Rule(r"tc filter add"),
             *pod_rules("w-0", "n1", "u0", qdisc="qdisc netem 40: parent 1:4"))
    facts(sb.run("inject"))
    tc = [c.argv[c.argv.index("tc"):] for c in sb.calls() if "tc" in c.argv and "show" not in c.argv]
    assert tc[1] == ["tc", "qdisc", "replace", "dev", "eth0", "parent", "1:4", "handle", "40:", "netem",
                     "loss", "7%", "duplicate", "3%", "delay", "40ms"]
    filters = [" ".join(t) for t in tc if t[1] == "filter"]
    assert len(filters) == 2
    assert all("match ip protocol 17 0xff" in f and "5060 0xffff flowid 1:4" in f for f in filters)
    assert {"sport", "dport"} == {f.split("match ip ")[2].split()[0] for f in filters}


# ── cpu_starve ────────────────────────────────────────────────────────────


def test_cpu_starve_caps_the_pod_level_cgroup_and_keeps_the_prior_value(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "cpu_starve", quota_us="20000")
    sb.rules(
        live("app=b2bua-worker", "w-0 u0 n1 True\n"),
        Rule(r"docker exec n1 cat /sys/fs/cgroup/kubepods/pod1/cpu.max$", "max 100000\n", once=True),
        Rule(r"docker exec n1 sh -c echo '20000 100000' > '/sys/fs/cgroup/kubepods/pod1/cpu.max'$"),
        Rule(r"docker exec n1 cat /sys/fs/cgroup/kubepods/pod1/cpu.max$", "20000 100000\n"),
        *pod_rules("w-0", "n1", "u0"),
    )
    f = facts(sb.run("inject"))
    assert (sb.event_dir / "starved").read_text() == "w-0 n1 /sys/fs/cgroup/kubepods/pod1 max 100000\n"
    assert f["pods"] == {"w-0": {"cpu_max": "20000 100000", "was": "max 100000"}}


def test_cpu_starve_heal_writes_back_the_prior_cap_and_leaves_a_gone_cgroup(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "cpu_starve")
    sb.state("starved", "w-0 n1 /sys/fs/cgroup/x max 100000\nw-1 n2 /sys/fs/cgroup/y max 100000\n")
    sb.rules(
        Rule(r"docker exec n1 test -d /sys/fs/cgroup/x$"),
        Rule(r"docker exec n1 sh -c echo 'max 100000' > '/sys/fs/cgroup/x/cpu.max'$"),
        Rule(r"docker exec n1 cat /sys/fs/cgroup/x/cpu.max$", "max 100000\n"),
        Rule(r"docker exec n2 test -d /sys/fs/cgroup/y$", rc=1),
        Rule(r"docker exec n2 true$"),
    )
    f = facts(sb.run("heal"))
    assert len(sb.lines("echo 'max 100000' > '/sys/fs/cgroup/x/cpu.max'")) == 2
    assert f["pods"] == {"w-0": "restored", "w-1": "gone"}


def test_cpu_starve_heal_fails_when_the_node_cannot_be_reached(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "cpu_starve")
    sb.state("starved", "w-1 n2 /sys/fs/cgroup/y max 100000\n")
    sb.rules(Rule(r"docker exec n2 test -d", rc=125), Rule(r"docker exec n2 true$", rc=125))
    failed(sb.run("heal"), "node n2 cannot be reached")


# ── node_stop ─────────────────────────────────────────────────────────────

RABBIT = live("app=rabbitmq", "r-0 u0 infra1 True\n")


def test_node_stop_never_stops_a_control_plane_node(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "node_stop")
    sb.rules(live("app=rabbitmq", "r-0 u0 cp True\n"),
             Rule(r"get node cp -o jsonpath=\{\.metadata\.labels\}", '{"node-role.kubernetes.io/control-plane": ""}'))
    failed(sb.run("inject"), "cp is a control-plane node")
    assert sb.index("docker stop") == -1


def test_node_stop_stops_the_node_of_the_target(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "node_stop")
    sb.rules(
        RABBIT,
        Rule(r"get node infra1 -o jsonpath=\{\.metadata\.labels\}", '{"tier": "infra"}'),
        Rule(r"get pods --field-selector spec.nodeName=infra1 -o json", '{"items": [{"metadata": {"name": "r-0"}}]}'),
        kubelet_ip_rule("infra1", "172.20.0.5"), keep_ip_rule("infra1"),
        Rule(r"docker stop -t 0 infra1$"),
    )
    f = facts(sb.run("inject"))
    assert (f["nodes"], f["pods"]) == (["infra1"], ["r-0"])


def test_node_stop_records_the_kubelet_address_and_keeps_it_before_the_stop(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "node_stop")
    sb.rules(
        RABBIT,
        Rule(r"get node infra1 -o jsonpath=\{\.metadata\.labels\}", '{"tier": "infra"}'),
        Rule(r"get pods --field-selector spec.nodeName=infra1 -o json", '{"items": []}'),
        kubelet_ip_rule("infra1", "172.20.0.5"), keep_ip_rule("infra1"),
        Rule(r"docker stop -t 0 infra1$"),
    )
    facts(sb.run("inject"))
    assert (sb.event_dir / "node_ips").read_text() == "infra1 172.20.0.5\n"
    assert sb.index("rm -f /kind/old-ipv4") < sb.index("docker stop")


def test_node_stop_stops_nothing_when_the_kubelet_address_cannot_be_read(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "node_stop")
    sb.rules(
        RABBIT,
        Rule(r"get node infra1 -o jsonpath=\{\.metadata\.labels\}", '{"tier": "infra"}'),
        Rule(r"get pods --field-selector spec.nodeName=infra1 -o json", '{"items": []}'),
        kubelet_ip_rule("infra1", ""),
    )
    failed(sb.run("inject"), "the kubelet address of infra1 cannot be read")
    assert sb.index("docker stop") == -1


def test_node_stop_stops_the_nodes_its_node_selector_names(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "node_stop", node_selector="tier=app")
    sb.rules(
        RABBIT,
        Rule(r"get nodes -l tier=app -o jsonpath", "a1\na2\n"),
        Rule(r"get node a[12] -o jsonpath=\{\.metadata\.labels\}", '{"tier": "app"}'),
        Rule(r"get pods --field-selector spec.nodeName=a[12] -o json", '{"items": []}'),
        kubelet_ip_rule("a1", "172.20.0.5"), kubelet_ip_rule("a2", "172.20.0.6"), keep_ip_rule("a1"), keep_ip_rule("a2"),
        Rule(r"docker stop -t 0 a[12]$"),
    )
    f = facts(sb.run("inject"))
    assert sb.lines("docker stop") == ["docker stop -t 0 a1", "docker stop -t 0 a2"]
    assert f["nodes"] == ["a1", "a2"]
    assert (sb.event_dir / "node_ips").read_text() == "a1 172.20.0.5\na2 172.20.0.6\n"


def node_heal(tmp_path: Path, running: str = "true", *, a1_started_on: str = "172.20.0.5",
              a1_reads: str = "172.20.0.5") -> Sandbox:
    """Two stopped nodes recorded at 172.20.0.5 and .6; a1's start leaves its
    kubelet flags at `a1_started_on` and the API reads its InternalIP as
    `a1_reads` once Ready."""
    sb = Sandbox(tmp_path, "node_stop")
    sb.state("nodes", "a1\na2\n")
    sb.state("node_ips", "a1 172.20.0.5\na2 172.20.0.6\n")
    sb.rules(
        Rule(r"get node a[12] -o jsonpath=\{\.status\.conditions", "Unknown"),
        Rule(r"docker start a[12]$"),
        Rule(r"^docker exec a[12] systemctl is-active --quiet kubelet$"),
        kubelet_ip_rule("a1", a1_started_on, once=True), kubelet_ip_rule("a2", "172.20.0.6"),
        Rule(r"^docker exec a1 sed -i s/--node-ip=\[\^ \"\]\*/--node-ip=172\.20\.0\.5/ /var/lib/kubelet/kubeadm-flags\.env$"),
        Rule(r"^docker exec a1 systemctl restart kubelet$"),
        Rule(r"wait --for=condition=Ready node/a[12] --timeout="),
        Rule(r"get node a1 -o jsonpath=\{\.status\.addresses", a1_reads),
        Rule(r"get node a2 -o jsonpath=\{\.status\.addresses", "172.20.0.6"),
        Rule(r"docker inspect -f \{\{\.State\.Running\}\} a[12]$", running),
    )
    return sb


def test_node_stop_heal_starts_every_node_before_waiting_on_any(tmp_path: Path) -> None:
    sb = node_heal(tmp_path)
    f = facts(sb.run("heal"))
    assert sb.index("docker start a1") < sb.index("docker start a2") < sb.index("node/a1")
    assert sb.index("sed -i") == -1 and sb.index("systemctl restart") == -1
    nodes = as_obj(f["nodes"])
    assert nodes == {
        "a1": {"not_ready_seen": True, "ready_at_ms": as_obj(nodes["a1"])["ready_at_ms"], "address_set_back": False},
        "a2": {"not_ready_seen": True, "ready_at_ms": as_obj(nodes["a2"])["ready_at_ms"], "address_set_back": False},
    }


def test_node_stop_heal_sets_back_a_kubelet_address_its_start_changed(tmp_path: Path) -> None:
    sb = node_heal(tmp_path, a1_started_on="192.168.60.11")
    f = facts(sb.run("heal"))
    assert sb.index("is-active") < sb.index("sed -i") < sb.index("systemctl restart kubelet") < sb.index("node/a1")
    assert sb.lines("sed -i")[0].startswith("docker exec a1 ") and len(sb.lines("sed -i")) == 1
    assert as_obj(as_obj(f["nodes"])["a1"])["address_set_back"] is True
    assert as_obj(as_obj(f["nodes"])["a2"])["address_set_back"] is False


def test_node_stop_heal_fails_when_the_api_never_reads_the_recorded_address(tmp_path: Path) -> None:
    sb = node_heal(tmp_path, a1_reads="192.168.60.11")
    sb.env["HAKIT_PARAM_READY_TIMEOUT_S"] = "2"
    failed(sb.run("heal"), "a1 is not back at 172.20.0.5")


def test_node_stop_heal_of_a_node_with_no_recorded_address_only_waits_ready(tmp_path: Path) -> None:
    sb = node_heal(tmp_path)
    sb.state("node_ips", "")
    facts(sb.run("heal"))
    assert sb.index("docker exec") == -1 and sb.index("status.addresses") == -1


def test_node_stop_heal_fails_when_a_node_is_not_running_a_second_later(tmp_path: Path) -> None:
    failed(node_heal(tmp_path, running="false").run("heal"), "a1 is not running a second after its start")


# ── kubelet_stop ──────────────────────────────────────────────────────────


def test_kubelet_stop_stops_the_kubelets_its_node_selector_names(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "kubelet_stop", node_selector="tier=app")
    sb.rules(
        Rule(r"get nodes -l tier=app -o jsonpath", "a1\na2\n"),
        Rule(r"get pods --field-selector spec.nodeName=a[12] -o json", '{"items": [{"metadata": {"name": "w"}}]}'),
        Rule(r"docker exec a[12] systemctl stop kubelet$"),
    )
    f = facts(sb.run("inject"))
    assert sb.lines("systemctl stop") == ["docker exec a1 systemctl stop kubelet", "docker exec a2 systemctl stop kubelet"]
    assert f["nodes"] == ["a1", "a2"] and f["pods"] == ["w", "w"]


def test_kubelet_stop_reads_the_node_its_pod_runs_on(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "kubelet_stop", pod="w-1")
    sb.rules(
        Rule(r"get pod w-1 -o jsonpath=\{\.spec\.nodeName\}$", "a2"),
        Rule(r"get pods --field-selector spec.nodeName=a2 -o json", '{"items": [{"metadata": {"name": "w-1"}}]}'),
        Rule(r"docker exec a2 systemctl stop kubelet$"),
    )
    assert facts(sb.run("inject"))["nodes"] == ["a2"]
    assert sb.lines("systemctl stop") == ["docker exec a2 systemctl stop kubelet"]


def test_kubelet_stop_with_no_selector_stops_every_kubelet(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "kubelet_stop")
    sb.rules(
        Rule(r"get nodes -o jsonpath", "cp\na1\n"),
        Rule(r"get pods --field-selector spec.nodeName=(cp|a1) -o json", '{"items": []}'),
        Rule(r"docker exec (cp|a1) systemctl stop kubelet$"),
    )
    assert facts(sb.run("inject"))["nodes"] == ["cp", "a1"]


def kubelet_heal(tmp_path: Path, ready: str = "Unknown", active_rc: int = 0) -> Sandbox:
    sb = Sandbox(tmp_path, "kubelet_stop")
    sb.state("nodes", "a1\n")
    sb.rules(
        Rule(r"get node a1 -o jsonpath=\{\.status\.conditions", ready),
        Rule(r"docker exec a1 systemctl start kubelet$"),
        Rule(r"docker exec a1 systemctl is-active --quiet kubelet$", rc=active_rc),
    )
    return sb


def test_kubelet_stop_heal_starts_the_kubelet_and_says_the_loss_was_seen(tmp_path: Path) -> None:
    f = facts(kubelet_heal(tmp_path).run("heal"))
    assert as_obj(f["nodes"])["a1"] == {"not_ready_seen": True}


def test_kubelet_stop_heal_fails_when_the_kubelet_does_not_run(tmp_path: Path) -> None:
    failed(kubelet_heal(tmp_path, active_rc=3).run("heal"), "the kubelet of a1 does not run")


def test_kubelet_stop_heal_starts_the_kubelet_when_the_api_cannot_be_read(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "kubelet_stop")
    sb.state("nodes", "a1\n")
    sb.rules(
        Rule(r"get node a1 -o jsonpath=\{\.status\.conditions", rc=1),
        Rule(r"docker exec a1 systemctl start kubelet$"),
        Rule(r"docker exec a1 systemctl is-active --quiet kubelet$"),
    )
    f = facts(sb.run("heal"))
    assert sb.index("systemctl start kubelet") >= 0
    assert as_obj(f["nodes"])["a1"] == {"not_ready_seen": None}


def test_kubelet_stop_heal_fails_a_long_stop_with_no_effect_after_starting_the_kubelet(tmp_path: Path) -> None:
    sb = kubelet_heal(tmp_path, ready="True")
    sb.state("stopped_at_ms", "1000\n")
    failed(sb.run("heal"), "no effect: a1")
    assert sb.index("systemctl start kubelet") >= 0


def test_kubelet_stop_heal_passes_a_restart_too_short_to_flip(tmp_path: Path) -> None:
    sb = kubelet_heal(tmp_path, ready="True")
    f = facts(sb.run("heal"))
    assert as_obj(f["nodes"])["a1"] == {"not_ready_seen": False}


def test_kubelet_stop_probe_waits_for_the_node_and_its_pods(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "kubelet_stop")
    sb.state("nodes", "a1\n")
    sb.rules(
        Rule(r"get node a1 -o jsonpath=\{\.status\.conditions", "True"),
        Rule(
            r"get pods --field-selector spec.nodeName=a1 -o json",
            json.dumps({"items": [{"metadata": {"name": "w"}, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}]}}]}),
        ),
    )
    assert sb.run("probe").returncode == 75


def test_freeze_heal_counts_a_container_terminated_since_the_freeze(tmp_path: Path) -> None:
    """A liveness restart the count does not show yet: the container's last
    termination after the freeze is counted."""
    sb = freeze_heal(tmp_path)
    sb.state("applied_at_ms", "1793682891925\n")
    rules = json.loads(sb.rules_file.read_text())
    rules.insert(0, {"match": r"get pod l-0 --ignore-not-found -o jsonpath=\{range \.status\.containerStatuses\[\*\]\}\{\.lastState",
                     "stdout": "2026-11-03T05:15:10Z\n", "rc": 0, "once": False})
    sb.rules_file.write_text(json.dumps(rules))
    f = facts(sb.run("heal"))
    assert as_obj(f["pods"])["l-0"] == {"state": "healed", "restarts": 0, "terminated_since_applied": 1}
