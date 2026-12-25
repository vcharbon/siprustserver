"""The partial-degradation faults against fake `kubectl` and `docker`: a
jittered or port-scoped netem, a slow resolver, a sub-second or periodic
freeze timed on the node, one process of a container stopped or killed, and a
broker resource alarm raised and cleared, and a noisy neighbour
starving a target's node of CPU."""

from __future__ import annotations

import subprocess
from pathlib import Path

from exe_kit import Rule, Sandbox, facts, failed, live, pod_rules
from hakit.jsonval import as_list, as_obj

LIMITER = live("app=call-limiter", "l-0 u0 n1 True\n")
WORKER = live("app=b2bua-worker", "w-0 u0 n1 True\n")
BROKER = live("app=rabbitmq", "mq-0 u0 n1 True\n")
NETEM = "qdisc netem 40: parent 1:4"
# node-loop.sh's node shells on n1: the start's probe, the stop, the state read.
LOOP_PROBE = r"(?s)^docker exec n1 sh -c loop\(\).*> /dev/null _ "
LOOP_STOP = r"(?s)^docker exec n1 sh -c loop\(\).*rm -f"
LOOP_STATE = r"(?s)^docker exec n1 sh -c loop\(\).*echo gone"


def tc_calls(sb: Sandbox) -> list[list[str]]:
    return [c.argv[c.argv.index("tc"):] for c in sb.calls() if "tc" in c.argv and "show" not in c.argv]


def port_tree(sb: Sandbox) -> tuple[list[str], str]:
    """The one exec of a port-scoped netem: its filters and its netem command."""
    (script,) = [c.argv[-1] for c in sb.calls() if c.argv[-3:-1] == ["sh", "-c"] and "prio bands 4" in c.argv[-1]]
    steps = script.split(" && ")
    return [s for s in steps if " filter add " in s], steps[-1]


# ── netem: jitter, distribution, one port ────────────────────────────────


def test_net_delay_spreads_the_delay_with_its_distribution(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "net_delay", delay_ms="80", jitter_ms="40", correlation_pct="25", distribution="pareto")
    sb.rules(LIMITER, Rule(r"tc qdisc replace"), *pod_rules("l-0", "n1", "u0", qdisc="qdisc netem 8001: root"))
    facts(sb.run("inject"))
    assert tc_calls(sb) == [["tc", "qdisc", "replace", "dev", "eth0", "root", "netem",
                             "delay", "80ms", "40ms", "25%", "distribution", "pareto"]]


def test_net_delay_refuses_a_distribution_without_jitter(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "net_delay", distribution="normal")
    sb.rules(LIMITER)
    failed(sb.run("inject"), "needs a jitter_ms above 0")
    assert sb.index("tc") == -1


def test_net_delay_on_one_port_steers_only_that_ports_packets(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "net_delay", delay_ms="30", port="6379")
    sb.rules(LIMITER, Rule(r"sh -c tc qdisc replace"), *pod_rules("l-0", "n1", "u0", qdisc=NETEM))
    facts(sb.run("inject"))
    filters, netem = port_tree(sb)
    assert netem == "tc qdisc replace dev eth0 parent 1:4 handle 40: netem delay 30ms"
    assert len(filters) == 2
    assert all("match ip protocol 6 0xff" in f and "6379 0xffff flowid 1:4" in f for f in filters)


def test_net_delay_on_one_port_lands_whole_on_every_target_before_any_is_proven(tmp_path: Path) -> None:
    """Each pod's prio tree, its filters and the netem go in one exec, the
    netem last, so neither direction of the port is delayed before the
    other; every target is armed before the first residue read, so no pod's
    link is delayed while another's waits on proofs."""
    sb = Sandbox(tmp_path, "net_delay", delay_ms="20", port="9092")
    sb.env |= {"HAKIT_TARGET_SELECTOR": "app=b2bua-worker", "HAKIT_TARGET_PICK": "all"}
    sb.rules(live("app=b2bua-worker", "w-0 u0 n1 True\nw-1 u1 n2 True\n"), Rule(r"nsenter -t 111 -n -- (sh -c|tc qdisc replace|tc filter add) "),
             *pod_rules("w-0", "n1", "u0", qdisc=NETEM), *pod_rules("w-1", "n2", "u1", qdisc=NETEM))
    facts(sb.run("inject"))
    calls = sb.calls()
    writes = [i for i, c in enumerate(calls) if " tc " in f" {c.line} " and "qdisc show" not in c.line]
    assert [calls[i].argv[1] for i in writes] == ["exec", "exec"], [calls[i].line for i in writes]
    assert [calls[i].argv[2] for i in writes] == ["n1", "n2"]
    for i in writes:
        line = calls[i].line
        assert line.count("filter add") == 2 and line.rindex("filter add") < line.index("netem delay 20ms"), line
    assert writes[-1] < sb.index("tc qdisc show")


def test_net_delay_on_one_port_resolves_every_target_before_its_first_write(tmp_path: Path) -> None:
    """Both pods' sandboxes are looked up before the first write, so the two
    writes go out back to back, no lookup between them."""
    sb = Sandbox(tmp_path, "net_delay", delay_ms="20", port="9092")
    sb.env |= {"HAKIT_TARGET_SELECTOR": "app=b2bua-worker", "HAKIT_TARGET_PICK": "all"}
    sb.rules(live("app=b2bua-worker", "w-0 u0 n1 True\nw-1 u1 n2 True\n"), Rule(r"nsenter -t 111 -n -- sh -c "),
             *pod_rules("w-0", "n1", "u0", qdisc=NETEM), *pod_rules("w-1", "n2", "u1", qdisc=NETEM))
    facts(sb.run("inject"))
    lines = [c.line for c in sb.calls()]
    first, last = (i for i, ln in enumerate(lines) if "sh -c tc qdisc replace" in ln)
    assert last == first + 1, lines[first : last + 1]
    sandboxes = [i for i, ln in enumerate(lines) if "crictl inspectp" in ln]
    assert len(sandboxes) == 2 and max(sandboxes) < first, lines


def test_net_delay_heal_removes_the_prio_root_a_failed_install_left(tmp_path: Path) -> None:
    """An install that failed after its prio root leaves no netem, only the
    root: the heal deletes it and proves it gone."""
    bare = "qdisc prio 1: root refcnt 2 bands 4 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1\n"
    sb = Sandbox(tmp_path, "net_delay", port="9092")
    sb.state("targets", "w-0 u0 n1\n")
    sb.rules(Rule(r"nsenter -t 111 -n -- tc qdisc del dev eth0 root$"),
             *pod_rules("w-0", "n1", "u0", qdisc=[bare, "qdisc noqueue 0: root\n"]))
    f = facts(sb.run("heal"))
    assert len(sb.lines("tc qdisc del dev eth0 root")) == 1
    assert as_obj(f["pods"])["w-0"] == {"state": "healed", "restarts": None, "terminated_since_applied": None}


def test_net_loss_on_one_port_drops_with_its_correlation(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "net_loss", loss_pct="2", correlation_pct="50", port="5672", protocol="any")
    sb.rules(LIMITER, Rule(r"sh -c tc qdisc replace"), *pod_rules("l-0", "n1", "u0", qdisc=NETEM))
    facts(sb.run("inject"))
    filters, netem = port_tree(sb)
    assert netem.endswith(" netem loss 2% 50%")
    assert {"6", "17"} == {f.split("match ip protocol ")[1].split()[0] for f in filters} and len(filters) == 4


def test_net_loss_refuses_an_unknown_protocol(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "net_loss", loss_pct="2", port="5672", protocol="sctp")
    sb.rules(LIMITER, Rule(r"tc qdisc replace"), *pod_rules("l-0", "n1", "u0"))
    failed(sb.run("inject"), "protocol 'sctp' is none of tcp, udp, any")


def test_dns_delay_delays_port_53_on_both_transports(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "dns_delay", delay_ms="1500")
    sb.rules(WORKER, Rule(r"sh -c tc qdisc replace"), *pod_rules("w-0", "n1", "u0", qdisc=NETEM))
    facts(sb.run("inject"))
    filters, netem = port_tree(sb)
    assert netem.endswith(" netem delay 1500ms")
    assert len(filters) == 4 and all(" 53 0xffff flowid 1:4" in f for f in filters)
    assert {"6", "17"} == {f.split("match ip protocol ")[1].split()[0] for f in filters}


# ── pod_freeze: sub-second and periodic ──────────────────────────────────


def test_a_sub_second_freeze_is_timed_on_the_node_and_proven_thawed(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze", freeze_ms="300")
    sb.rules(LIMITER, Rule(r"(?s)docker exec n1 sh -c echo 1 > \"\$1\"; a=.* _ /sys/fs/cgroup/kubepods/pod1/cgroup\.freeze 0\.300$", "301\n"),
             *pod_rules("l-0", "n1", "u0"))
    f = facts(sb.run("inject"))
    assert f["held_ms"] == {"l-0": 301} and f["freeze_ms"] == 300
    assert sb.index("docker exec -d") == -1


def test_a_sub_second_freeze_fails_when_the_pod_stays_frozen(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze", freeze_ms="300")
    sb.rules(LIMITER, Rule(r"(?s)docker exec n1 sh -c echo 1 > ", "300\n"), *pod_rules("l-0", "n1", "u0", frozen="1"))
    failed(sb.run("inject"), "l-0 is still frozen after its 300 ms freeze")


def test_a_periodic_freeze_runs_a_node_loop_that_heal_stops_before_the_thaw(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze", freeze_ms="100", every_ms="10000")
    sb.rules(LIMITER, Rule(r"(?s)^docker exec -d n1 sh -c "), Rule(LOOP_PROBE),
             *pod_rules("l-0", "n1", "u0"))
    f = facts(sb.run("inject"))
    (start,) = [c.argv for c in sb.calls() if c.argv[:3] == ["docker", "exec", "-d"]]
    assert start[-4:] == ["_", "/sys/fs/cgroup/kubepods/pod1/cgroup.freeze", "0.100", "9.900"]
    assert "while :; do echo 1 >" in start[-5]
    assert f["every_ms"] == 10000 and "held_ms" not in f
    loops = (sb.event_dir / "loops").read_text().split()
    assert loops[0] == "n1" and loops[1].startswith("/run/hakit-loop-r-1-001-pod_freeze-l-0")
    sb.state("targets", "l-0 u0 n1\n")
    sb.rules(Rule(LOOP_STOP), *pod_rules("l-0", "n1", "u0"))
    facts(sb.run("heal"))
    assert sb.index("rm -f") < sb.index("cgroup.freeze'")


def test_a_periodic_freeze_refuses_a_period_under_its_freeze(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze", freeze_ms="500", every_ms="400")
    sb.rules(LIMITER, *pod_rules("l-0", "n1", "u0"))
    failed(sb.run("inject"), "every_ms 400 is not above freeze_ms 500")


def test_a_period_without_a_freeze_length_is_refused(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "pod_freeze", every_ms="500")
    sb.rules(LIMITER, *pod_rules("l-0", "n1", "u0"))
    failed(sb.run("inject"), "every_ms needs a freeze_ms")
    assert sb.index("cgroup.freeze") == -1, "nothing frozen"


# ── proc_freeze / proc_kill ──────────────────────────────────────────────


INIT = "901 1 5000 server -f cfg\n"
WORKERS = "907 7 5100 server -f cfg\n908 8 5200 server -f cfg\n"


def proc_rules(state: str | list[str] = "R", rows: str = INIT + WORKERS) -> list[Rule]:
    """The reads lib/proc.sh makes for container `app` of mq-0 on n1: its
    cgroup, then its processes (init 1, workers 7 and 8)."""
    states = [state] if isinstance(state, str) else state
    return [
        Rule(r"get pod mq-0 -o jsonpath=\{\.spec\.containers\[0\]\.name\}$", "app"),
        Rule(r"docker exec n1 crictl ps --label io.kubernetes.pod.uid=u0 --name \^app\$ --state running -q$", "c1\n"),
        Rule(r"docker exec n1 crictl inspect --output go-template --template \{\{\.info\.pid\}\} c1$", "901"),
        Rule(r"docker exec n1 cat /proc/901/cgroup$", "0::/kubepods/pod1/c1\n"),
        Rule(r"(?s)docker exec n1 sh -c for p in .* _ /sys/fs/cgroup/kubepods/pod1/c1$", rows),
        *[Rule(r"(?s)docker exec n1 sh -c s=\$\(sed", s, once=True) for s in [{"R": "running", "T": "stopped", "Z": "gone"}[x] for x in states[:-1]]],
        Rule(r"(?s)docker exec n1 sh -c s=\$\(sed", {"R": "running", "T": "stopped", "Z": "gone"}[states[-1]]),
    ]


def test_proc_freeze_stops_the_picked_worker_never_the_init(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "proc_freeze", pid="8")
    sb.rules(BROKER, Rule(r"docker exec n1 kill -s STOP 908$"), *proc_rules(["R", "T"]), *pod_rules("mq-0", "n1", "u0"))
    f = facts(sb.run("inject"))
    assert f["procs"] == [{"pod": "mq-0", "pid": 8, "cmdline": "server -f cfg"}]
    assert sb.index("kill -s STOP 908") >= 0


def test_proc_freeze_picks_by_command_line_without_the_init(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "proc_freeze", match="server", choose="first", freeze_ms="400")
    sb.rules(BROKER, Rule(r"(?s)docker exec n1 sh -c kill -STOP .* _ 907 0\.400$", "402\n"), *proc_rules(), *pod_rules("mq-0", "n1", "u0"))
    f = facts(sb.run("inject"))
    assert f["held_ms"] == {"mq-0": 402} and as_obj(as_list(f["procs"])[0])["pid"] == 7


def test_proc_freeze_heal_continues_the_process_and_proves_it_running(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "proc_freeze")
    sb.state("targets", "mq-0 u0 n1\n")
    sb.state("procs", "mq-0 n1 907 7 5100\n")
    sb.state("restarts_before", '{"mq-0": 0}')
    sb.rules(Rule(r"docker exec n1 kill -s CONT 907$"), *proc_rules(["T", "R"]), *pod_rules("mq-0", "n1", "u0"))
    f = facts(sb.run("heal"))
    assert f["pods"] == {"mq-0": {"process": "running"}} and f["restarts"] == {"mq-0": 0}


def test_proc_kill_kills_the_picked_process_and_waits_until_it_is_gone(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "proc_kill", match="server", choose="last")
    sb.rules(BROKER, Rule(r"docker exec n1 kill -s KILL 908$"), *proc_rules(["R", "R", "Z"]), *pod_rules("mq-0", "n1", "u0"))
    f = facts(sb.run("inject"))
    assert as_obj(as_list(f["procs"])[0])["pid"] == 8 and f["signal"] == "KILL"


def test_the_process_faults_pick_a_helper_beside_the_init_by_default(tmp_path: Path) -> None:
    for incident, signal, after in (("proc_freeze", "STOP", "T"), ("proc_kill", "KILL", "Z")):
        home = tmp_path / incident
        home.mkdir()
        sb = Sandbox(home, incident)
        sb.rules(BROKER, Rule(rf"docker exec n1 kill -s {signal} 90[78]$"), *proc_rules(["R", after]), *pod_rules("mq-0", "n1", "u0"))
        assert as_obj(as_list(facts(sb.run("inject"))["procs"])[0])["pid"] in (7, 8)


def test_proc_kill_refuses_a_pid_the_container_does_not_hold(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "proc_kill", pid="42")
    sb.rules(BROKER, *proc_rules(), *pod_rules("mq-0", "n1", "u0"))
    failed(sb.run("inject"), "no process of mq-0/app matches")
    assert sb.index("kill -s") == -1


def test_proc_kill_spares_a_container_whose_one_process_is_its_init(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "proc_kill")
    sb.rules(BROKER, *proc_rules(rows=INIT), *pod_rules("mq-0", "n1", "u0"))
    failed(sb.run("inject"), "no process of mq-0/app matches")
    assert sb.index("kill -s") == -1


# ── broker_alarm ─────────────────────────────────────────────────────────


BROKERS = live("app=rabbitmq", "mq-0 u0 n1 True\nmq-1 u1 n2 True\n")
ALARMS_READ = r"rabbitmqctl -q eval .*rabbit_alarm:get_alarms\(\)"


def alarms(node: str, *alarmed: str) -> str:
    """A broker's answer to its alarm read: its own node, then the memory
    alarms listed, each naming the node it is raised on."""
    listed = ",".join(f"{{{{resource_limit,memory,'rabbit@{n}'}},[]}}" for n in alarmed)
    return f"{{'rabbit@{node}',[{listed}]}}\n"


def broker_rules(answers: list[str], pod: str = "mq-0") -> list[Rule]:
    """The reads of `pod`'s broker: its container, its watermark, then its
    alarm reads, each answer given once in order, the last one for good."""
    reads = rf"exec {pod} -c rabbitmq -- {ALARMS_READ}"
    return [
        Rule(rf"get pod {pod} -o jsonpath=\{{\.spec\.containers\[0\]\.name\}}$", "rabbitmq"),
        Rule(rf"exec {pod} -c rabbitmq -- rabbitmqctl -q eval vm_memory_monitor:get_vm_memory_high_watermark\(\)\.$", "0.4\n"),
        *[Rule(reads, a, once=True) for a in answers[:-1]],
        Rule(reads, answers[-1]),
    ]


def uid_rule(pod: str, uid: str) -> Rule:
    return Rule(rf"get pod {pod} --ignore-not-found -o jsonpath=\{{\.metadata\.uid\}}$", uid)


def test_broker_alarm_raises_the_memory_alarm_and_keeps_the_prior_watermark(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "broker_alarm")
    sb.rules(BROKER, Rule(r"rabbitmqctl -q set_vm_memory_high_watermark absolute 1$"),
             *broker_rules([alarms("mq-0"), alarms("mq-0", "mq-0")]))
    f = facts(sb.run("inject"))
    assert f["prior_limit"] == {"mq-0": "0.4"} and f["alarm"] == "memory"
    assert (sb.event_dir / "limits").read_text() == "mq-0 rabbitmq 0.4\n"


def test_broker_alarm_proves_each_broker_s_own_alarm_not_a_peer_s(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "broker_alarm")
    sb.rules(BROKERS, Rule(r"rabbitmqctl -q set_vm_memory_high_watermark absolute 1$"),
             *broker_rules([alarms("mq-0"), alarms("mq-0", "mq-0")]),
             *broker_rules([alarms("mq-1", "mq-0"), alarms("mq-1", "mq-0", "mq-1")], pod="mq-1"))
    f = facts(sb.run("inject"))
    assert f["prior_limit"] == {"mq-0": "0.4", "mq-1": "0.4"}
    reads = [line for line in sb.lines("exec mq-1 -c rabbitmq") if "rabbit_alarm:get_alarms" in line]
    assert len(reads) == 2, "mq-0's alarm, listed on mq-1, does not prove mq-1's"


def test_broker_alarm_heal_puts_the_watermark_back_and_proves_the_alarm_cleared(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "broker_alarm")
    sb.state("targets", "mq-0 u0 n1\n")
    sb.state("limits", "mq-0 rabbitmq {absolute,500000000}\n")
    sb.rules(uid_rule("mq-0", "u0"),
             Rule(r"rabbitmqctl -q set_vm_memory_high_watermark absolute 500000000$"), *broker_rules([alarms("mq-0")]))
    f = facts(sb.run("heal"))
    assert f["pods"] == {"mq-0": "healed"}


def heal_both(tmp_path: Path, mq0: str, mq1: str, *first: Rule) -> tuple[Sandbox, subprocess.CompletedProcess[str]]:
    """Heal two clustered brokers whose alarm reads answer `mq0` and `mq1`,
    the rules `first` taking precedence."""
    sb = Sandbox(tmp_path, "broker_alarm", wait_s="1")
    sb.state("targets", "mq-0 u0 n1\nmq-1 u1 n2\n")
    sb.state("limits", "mq-0 rabbitmq 0.4\nmq-1 rabbitmq 0.4\n")
    sb.rules(*first, uid_rule("mq-0", "u0"), uid_rule("mq-1", "u1"),
             Rule(r"rabbitmqctl -q set_vm_memory_high_watermark 0\.4$"),
             *broker_rules([mq0]), *broker_rules([mq1], pod="mq-1"))
    return sb, sb.run("heal")


def test_broker_alarm_heal_restores_every_broker_before_it_waits(tmp_path: Path) -> None:
    sb, res = heal_both(tmp_path, alarms("mq-0", "mq-1"), alarms("mq-1"))
    f = facts(res)
    assert f["pods"] == {"mq-0": "healed", "mq-1": "healed"}, "a peer's alarm listed on mq-0 is not mq-0's"
    restores = [i for i, c in enumerate(sb.calls()) if "set_vm_memory_high_watermark" in c.line]
    assert len(restores) == 2 and max(restores) < sb.index("rabbit_alarm:get_alarms")


def test_broker_alarm_heal_restores_the_other_broker_when_one_stays_alarmed(tmp_path: Path) -> None:
    sb, res = heal_both(tmp_path, alarms("mq-0", "mq-0"), alarms("mq-1"))
    failed(res, "mq-0 still reports its memory alarm")
    assert sb.index("exec mq-1 -c rabbitmq -- rabbitmqctl -q set_vm_memory_high_watermark 0.4") >= 0


def test_broker_alarm_heal_restores_the_other_broker_when_one_cannot_be_read(tmp_path: Path) -> None:
    unreadable = Rule(r"get pod mq-0 --ignore-not-found -o jsonpath=\{\.metadata\.uid\}$", rc=1)
    sb, res = heal_both(tmp_path, alarms("mq-0"), alarms("mq-1"), unreadable)
    failed(res, "mq-0 cannot be read")
    assert sb.index("exec mq-1 -c rabbitmq -- rabbitmqctl -q set_vm_memory_high_watermark 0.4") >= 0
    assert sb.index("exec mq-1 -c rabbitmq -- rabbitmqctl -q eval") >= 0, "mq-1's alarm proven cleared"
    assert sb.index("exec mq-0 -c rabbitmq") == -1


def test_broker_alarm_refuses_an_unknown_resource(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "broker_alarm", alarm="cpu")
    failed(sb.run("inject"), "alarm 'cpu' is none of memory, disk")


# ── cpu_hog: a noisy neighbour confined to the target's CPU set ──────────

CG = "/sys/fs/cgroup/kubepods/pod1"
EVIDENCE = rf"(?s)^docker exec n1 sh -c c=\"\$1\".* _ {CG} 111$"
POD_LINE = f"w-0 n1 {CG} 111 1000 2000 5000000 3 10 12\n"
# Eight CPUs, each core's two threads n and n+4.
LAYOUT = "".join(f"{c} {c % 4},{c % 4 + 4}\n" for c in range(8))
REQUEST = '{"spec": {"containers": [{"resources": {"requests": {"cpu": "3500m"}}}, {"resources": {}}]}}'
RESTORE = rf"(?s)^docker exec n1 sh -c d=\"\$1\".* _ {CG} $"


def hog_inject(tmp_path: Path, *extra: Rule, **params: str) -> Sandbox:
    sb = Sandbox(tmp_path, "cpu_hog", **params)
    sb.rules(*extra, WORKER, Rule(EVIDENCE, "1000 2000 5000000 3 10 12\n"),
             Rule(r"^kubectl --context kind-lab -n ns get pod w-0 -o json$", REQUEST),
             Rule(r"(?s)^docker exec n1 sh -c for c in \$\(tr , ", LAYOUT),
             Rule(rf"^docker exec n1 cat {CG}/cpuset\.cpus$", "\n"),
             Rule(r"(?s)^docker exec -d n1 sh -c "), Rule(LOOP_PROBE),
             Rule(rf"(?s)^docker exec n1 sh -c set=\"\$1\".* _ 2-3,6-7 {CG}$"),
             *pod_rules("w-0", "n1", "u0"))
    return sb


def test_cpu_hog_confines_the_target_to_whole_cores_of_its_request_and_pins_its_share_there(tmp_path: Path) -> None:
    sb = hog_inject(tmp_path, share="0.95", nice="5")
    f = facts(sb.run("inject"))
    assert f["sets"] == {"w-0": {"node": "n1", "cpus": "2-3,6-7", "workers": 4}} and f["pods"] == ["w-0"]
    (start,) = [c.argv for c in sb.calls() if c.argv[:3] == ["docker", "exec", "-d"]]
    assert start[-6:] == ["_", CG, "2-3,6-7", "4", "5", "130"]
    assert "taskset -c \"$set\" sh -c 'while :; do :; done'" in start[-7]
    assert sb.index("sh -c c=") < sb.index("exec -d") < sb.index('sh -c set="$1"')
    assert (sb.event_dir / "pods").read_text() == POD_LINE
    assert (sb.event_dir / "cpusets").read_text() == f"w-0 n1 {CG} -\n"


def test_cpu_hog_takes_the_cpus_it_is_given_over_the_request(tmp_path: Path) -> None:
    confined = Rule(rf"(?s)^docker exec n1 sh -c set=\"\$1\".* _ 3,7 {CG}$")
    f = facts(hog_inject(tmp_path, confined, cpus="1", share="1").run("inject"))
    assert f["sets"] == {"w-0": {"node": "n1", "cpus": "3,7", "workers": 2}}


def test_cpu_hog_refuses_a_set_that_leaves_no_cpu_of_the_node_outside(tmp_path: Path) -> None:
    failed(hog_inject(tmp_path, cpus="7").run("inject"), "would leave none of the node outside the sets")


def test_cpu_hog_refuses_a_share_out_of_range(tmp_path: Path) -> None:
    sb = Sandbox(tmp_path, "cpu_hog", share="0")
    sb.rules(WORKER)
    failed(sb.run("inject"), "share 0 is not above 0 and at most 2")


def hog_heal(tmp_path: Path, after: str, restored: int = 0) -> Sandbox:
    sb = Sandbox(tmp_path, "cpu_hog")
    sb.state("pods", POD_LINE)
    sb.state("cpusets", f"w-0 n1 {CG} -\n")
    sb.state("loops", "n1 /run/hakit-loop-r-1-001-cpu_hog-cpu-0.pid\n")
    sb.rules(Rule(EVIDENCE, after), Rule(LOOP_STOP),
             Rule(LOOP_STATE, "gone\n"), Rule(RESTORE, rc=restored))
    return sb


def test_cpu_hog_heal_puts_the_prior_cpuset_back_after_the_workers_stopped(tmp_path: Path) -> None:
    sb = hog_heal(tmp_path, "1900 3000 5900000 3 410 412\n")
    facts(sb.run("heal"))
    assert -1 < sb.index("rm -f") < sb.index('sh -c d="$1"')


def test_cpu_hog_heal_fails_while_the_cpuset_is_not_back(tmp_path: Path) -> None:
    failed(hog_heal(tmp_path, "1900 3000 5900000 3 410 412\n", restored=1).run("heal"), "the cpuset of w-0 is not back to ''")


def test_cpu_hog_heal_reads_the_evidence_before_the_stop_and_proves_the_starvation(tmp_path: Path) -> None:
    sb = hog_heal(tmp_path, "1900 3000 5900000 3 410 412\n")
    f = facts(sb.run("heal"))
    assert f["pods"] == {"w-0": {"node_busy_pct": 90, "cpu_stall_ms": 900, "throttled_periods": 0,
                                 "udp_rcvbuf_errors": 400, "udp_in_errors": 400}}
    assert f["starvation"] == "proven"
    assert sb.index("sh -c c=") < sb.index("rm -f")
    assert facts(sb.run("probe"))["starvation"] == "proven"


def test_cpu_hog_with_no_stall_fails_its_probe_as_not_proven(tmp_path: Path) -> None:
    sb = hog_heal(tmp_path, "1100 3000 5050000 3 10 12\n")
    assert facts(sb.run("heal"))["starvation"] == "not_proven"
    failed(sb.run("probe"), "starvation not proven: the most a target stalled for a CPU is 50 ms")
    sb.env["HAKIT_PARAM_REQUIRE_PROOF"] = "false"
    assert facts(sb.run("probe"))["starvation"] == "not_proven"


def test_cpu_hog_heal_run_again_keeps_its_first_reading(tmp_path: Path) -> None:
    sb = hog_heal(tmp_path, "1900 3000 5900000 3 410 412\n")
    facts(sb.run("heal"))
    sb.rules(Rule(LOOP_STOP), Rule(LOOP_STATE, "gone\n"), Rule(RESTORE))
    assert as_obj(as_obj(facts(sb.run("heal"))["pods"])["w-0"])["cpu_stall_ms"] == 900
    assert sb.index("sh -c c=") == -1
