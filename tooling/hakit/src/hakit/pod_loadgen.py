"""A loadgen stream placed in the cluster: one pod in the lab's namespace, for
a system under test the generator network cannot reach (ClusterIP Services).

It keeps the contract of the docker stream (`loadgen.py`): the same binary
and flags, one call-outcome record per call shipped to VictoriaLogs (as pods
reach it), the drain by `POST /drain` and the rate by `POST /rate`, both
through the API server's pod proxy, and the counters of the `metrics.prom`
the drained binary leaves. The pod's `gen` container is the binary, bound to
the pod's own address; its `keeper` container (a POSIX shell of the same
image) outlives it, so the stream directory the two share (`/stats`) is read
after the binary exited. Before the pod is removed every file of `/stats` and
the binary's log are copied into the stream directory on the host. The pod is
annotated for the in-cluster scrape, so its series reach VictoriaMetrics with
its `stream` and `shape` labels.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from .executor import Executor, ProcResult
from .generator import RecordCopy, Tally
from .jsonval import Json, as_list, as_obj
from .lab import Lab, resolve_target
from .loadgen import CASE_DIR, FINAL_METRICS, MEMORY_MIB, METRICS_PORT, LoadgenStream, case_file, parse_metrics
from .profile import Stream

STATS = "/stats"
# The pod's own address, set by the kubelet; `$(POD_IP)` in an argument expands to it.
POD_IP = "$(POD_IP)"
KEEPER = "trap 'exit 0' TERM; while :; do sleep 3600 & wait $!; done"
READY_TIMEOUT_S = 180
# The node disk `/stats` may fill before the kubelet evicts the pod: a record
# is about 2.7 KB, so 100 calls/s write about 1 GiB an hour.
STATS_SIZE_LIMIT = "32Gi"
# A long run's record file, through the API server's exec stream: 10 GiB at 6 MiB/s.
COPY_TIMEOUT_S = 1800
# A drain request the API server fails is sent again, this many times in all.
DRAIN_TRIES = 3


def count_records(path: Path) -> int:
    """The non-blank lines of a host file, read a line at a time; 0 when it is absent."""
    try:
        with path.open("rb") as fh:
            return sum(1 for ln in fh if ln.strip())
    except OSError:
        return 0


# The generator's memory: its process, and each call in flight (its dialog,
# transactions, timers and record, ~95 KB measured), with half again as margin.
# A limit set alone is also the pod's request, so the floor stays modest.
GEN_BASE_MIB = 256
GEN_FLOOR_MIB = 1024
GEN_CALL_BYTES = 96 * 1024
GEN_MARGIN = 1.5
# Beyond ring and hold, the setup a call spends in flight.
GEN_SETUP_S = 2.0


def gen_memory_mib(stream: Stream) -> int:
    """The gen container's memory limit: `params.memory_mib` when given, else
    the calls the stream's peak rate keeps in flight, at ring plus hold plus
    setup each, times the per-call bytes and the margin, above the process; at
    least the floor."""
    given = stream.params.get(MEMORY_MIB)
    if isinstance(given, int) and not isinstance(given, bool):
        return given
    in_flight = stream.peak_cps * (stream.ring_s + stream.hold_s + GEN_SETUP_S)
    calls_mib = in_flight * GEN_CALL_BYTES * GEN_MARGIN / (1 << 20)
    return max(GEN_FLOOR_MIB, GEN_BASE_MIB + math.ceil(calls_mib))


def pod_name(stream: str, tag: str) -> str:
    """A DNS-1123 name: `hakit-<stream><tag>`, `_` spelled `-`, at most 63."""
    return f"hakit-{stream}{tag}".replace("_", "-").lower()[:63].rstrip("-")


def case_map_name(run: str, stream: str, tag: str) -> str:
    """The ConfigMap of a stream's test case: `hakit-case-<run>-<stream><tag>`,
    `_` spelled `-`, lowercase, at most 253."""
    return f"hakit-case-{run}-{stream}{tag}".replace("_", "-").lower()[:253].rstrip("-")


class PodLoadgenStream:
    def __init__(
        self,
        run: str,
        stream: Stream,
        slot: int,
        stream_dir: Path,
        lab: Lab,
        executor: Executor,
        call_id_tag: str = "",
    ) -> None:
        self.inner = LoadgenStream(run, stream, slot, stream_dir, lab, executor, call_id_tag)
        self.run = run
        self.stream = stream
        self.call_id_tag = call_id_tag
        self.dir = stream_dir
        self.lab = lab
        self.executor = executor
        self.name = pod_name(stream.name, call_id_tag)
        self.case = case_file(stream)
        self.case_map = case_map_name(run, stream.name, call_id_tag)
        # Set once `/stats` was copied out: the files are read from the host then.
        self.copied = False
        # The `gen` container's state once read terminated: a stopped binary
        # never runs again (restartPolicy Never), so no later read revives it.
        self.terminated: Json | None = None

    @property
    def records_path(self) -> Path:
        return self.dir / "records.jsonl"

    def max_concurrent(self) -> int:
        return self.inner.max_concurrent()

    def _kubectl(self, *args: str, timeout_s: float = 60) -> ProcResult:
        return self.executor.run(
            ["kubectl", "--context", self.lab.kube_context, "-n", self.lab.namespace, *args], timeout_s=timeout_s
        )

    def manifest(self, target: str) -> Json:
        argv = self.inner.argv(target=target, bind_ip=POD_IP, records_url=self.lab.vlogs_url_from_pods)
        image = str(self.stream.params["image"])
        mount: list[Json] = [{"name": "stats", "mountPath": STATS}]
        volumes: list[Json] = [{"name": "stats", "emptyDir": {"sizeLimit": STATS_SIZE_LIMIT}}]
        gen_mounts = list(mount)
        if self.case is not None:
            gen_mounts.append({"name": "case", "mountPath": CASE_DIR, "readOnly": True})
            volumes.append({"name": "case", "configMap": {"name": self.case_map}})
        selector = dict(kv.split("=", 1) for kv in self.lab.pod_node_selector.split(",") if "=" in kv)
        spec: Json = {
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 5,
            "containers": [
                {
                    "name": "gen",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": argv[:1],
                    "args": argv[1:],
                    "env": [{"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
                    # The scrape keeps the declared port the annotation names.
                    "ports": [{"name": "metrics", "containerPort": METRICS_PORT}],
                    "volumeMounts": gen_mounts,
                    "resources": {"limits": {"cpu": "4", "memory": f"{gen_memory_mib(self.stream)}Mi"}},
                },
                {
                    "name": "keeper",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["sh", "-c", KEEPER],
                    "volumeMounts": mount,
                    "resources": {"requests": {"cpu": "10m", "memory": "8Mi"}},
                },
            ],
            # On the node's disk, so the records of a long run never count
            # against the gen container's memory. loadgen writes them from one
            # thread off the call path, through a queue of 65 536 records, so
            # a disk stall delays no call.
            "volumes": volumes,
        }
        if selector:
            spec["nodeSelector"] = selector
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": self.name,
                "namespace": self.lab.namespace,
                "labels": {"hakit-run": self.run, "hakit-stream": self.stream.name},
                "annotations": {"prometheus.io/scrape": "true", "prometheus.io/port": str(METRICS_PORT)},
            },
            "spec": spec,
        }

    def start(self) -> str | None:
        target, err = resolve_target(self.lab, self.executor, self.stream.target)
        if target is None:
            return f"loadgen pod of {self.stream.name} did not start: {err}"
        self._kubectl("delete", "pod", self.name, "--grace-period=0", "--force", "--ignore-not-found", timeout_s=120)
        err = self._create_case_map()
        if err is not None:
            return f"loadgen pod of {self.stream.name}: its test case was refused: {err}"
        path = self.dir / "pod.json"
        path.write_text(json.dumps(self.manifest(target), indent=1) + "\n")
        res = self._kubectl("create", "-f", str(path))
        if res.rc != 0:
            return f"loadgen pod of {self.stream.name} was refused: {res.stderr.strip()[:300]}"
        ready = self._kubectl(
            "wait", "--for=condition=Ready", f"pod/{self.name}", f"--timeout={READY_TIMEOUT_S}s", timeout_s=READY_TIMEOUT_S + 30
        )
        if ready.rc != 0:
            return f"loadgen pod of {self.stream.name} not ready in {READY_TIMEOUT_S} s: {ready.stderr.strip()[:300]}"
        return None

    def _create_case_map(self) -> str | None:
        """The stream's test case as a ConfigMap of the run; None once it is
        created, or when the stream has none."""
        if self.case is None:
            return None
        self._delete_case_map()
        doc: Json = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": self.case_map,
                "namespace": self.lab.namespace,
                "labels": {"hakit-run": self.run, "hakit-stream": self.stream.name},
            },
            "data": {self.case.name: self.case.read_text()},
        }
        path = self.dir / "case-configmap.json"
        path.write_text(json.dumps(doc, indent=1) + "\n")
        res = self._kubectl("create", "-f", str(path))
        return None if res.rc == 0 else res.stderr.strip()[:300]

    def _delete_case_map(self) -> None:
        if self.case is not None:
            self._kubectl("delete", "configmap", self.case_map, "--ignore-not-found", "--wait=false", timeout_s=60)

    def _gen_state(self) -> Json | None:
        """The `gen` container's state; `{"gone": {}}` when the pod no longer
        exists; None when it could not be read. A state once read terminated
        is kept, so its exit code outlives the pod and a failed read."""
        if self.terminated is not None:
            return self.terminated
        res = self._kubectl("get", "pod", self.name, "-o", "json", timeout_s=30)
        if res.rc != 0:
            return {"gone": {}} if "NotFound" in res.stderr else None
        try:
            status = as_obj(as_obj(json.loads(res.stdout)).get("status", {}))
        except ValueError:
            return None
        for c in as_list(status.get("containerStatuses", [])):
            cs = as_obj(c)
            if cs.get("name") == "gen":
                state = as_obj(cs.get("state", {}))
                if "terminated" in state:
                    self.terminated = state
                return state
        return None

    def running(self) -> bool:
        """False only once the binary is known to have stopped (terminated, or
        its pod gone): a state the API server did not answer is read again at
        the next tick, never taken for a dead generator."""
        state = self._gen_state()
        return state is None or not ("terminated" in state or "gone" in state)

    def exit_code(self) -> int | None:
        state = self._gen_state()
        done = None if state is None else state.get("terminated")
        code = None if done is None else as_obj(done).get("exitCode")
        return code if isinstance(code, int) else None

    def clean_exit(self, code: int | None) -> bool:
        """A drained loadgen exits 0 once its records are sealed."""
        return code == 0

    def _post(self, path: str) -> bool:
        """POST to the binary's HTTP endpoint through the API server's pod proxy."""
        empty = self.dir / "empty.body"
        empty.write_text("")
        raw = f"/api/v1/namespaces/{self.lab.namespace}/pods/{self.name}:{METRICS_PORT}/proxy/{path}"
        return self._kubectl("create", "--raw", raw, "-f", str(empty), timeout_s=30).rc == 0

    def drain(self) -> bool:
        """The binary's drain is idempotent: a request the API server failed is
        sent again, up to DRAIN_TRIES times."""
        return any(self._post("drain") for _ in range(DRAIN_TRIES))

    def set_rate(self, cps: float) -> bool:
        return self._post(f"rate?cps={cps:g}")

    def _read(self, name: str) -> str | None:
        if self.copied:
            return self.executor.read_text(self.dir / name)
        res = self._kubectl("exec", self.name, "-c", "keeper", "--", "cat", f"{STATS}/{name}", timeout_s=120)
        return res.stdout if res.rc == 0 else None

    def _live_metrics(self) -> str | None:
        """The binary's `/metrics` body through the API server's pod proxy."""
        raw = f"/api/v1/namespaces/{self.lab.namespace}/pods/{self.name}:{METRICS_PORT}/proxy/metrics"
        res = self._kubectl("get", "--raw", raw, timeout_s=30)
        return res.stdout if res.rc == 0 else None

    def tally(self) -> Tally:
        """The counters of the last `/metrics` body, left in `metrics.prom` as
        loadgen exits; the live endpoint through the pod proxy while it runs."""
        text = self._read(FINAL_METRICS)
        if text is None and not self.copied:
            text = self._live_metrics()
        return parse_metrics(text or "", self.stream.name)

    def held_tally(self) -> Tally | None:
        """The live endpoint's counters: `POST /rate?cps=0` has parked the rate
        by the time it answers."""
        text = self._live_metrics()
        t = None if text is None else parse_metrics(text, self.stream.name)
        return t if t is not None and t.calls is not None else None

    def record_copy(self) -> RecordCopy:
        """loadgen writes its record file itself."""
        return RecordCopy(True)

    def local_records(self) -> int:
        """The non-blank lines of `records.jsonl`, counted where the file lies:
        a long run's file is never read into the runner."""
        if self.copied:
            return count_records(self.records_path)
        res = self._kubectl(
            "exec", self.name, "-c", "keeper", "--", "grep", "-c", "[^[:space:]]", f"{STATS}/records.jsonl", timeout_s=COPY_TIMEOUT_S
        )
        try:
            return int(res.stdout.strip())
        except ValueError:
            return 0

    def _copy(self, dest: Path, *args: str) -> None:
        """A kubectl command's stdout streamed into `dest`, kept only when it succeeded."""
        part = dest.with_name(dest.name + ".part")
        argv = ["kubectl", "--context", self.lab.kube_context, "-n", self.lab.namespace, *args]
        if self.executor.run_to_file(argv, part, timeout_s=COPY_TIMEOUT_S).rc == 0:
            part.replace(dest)
        else:
            part.unlink(missing_ok=True)

    def copy_out(self) -> None:
        """Every file of `/stats` and the binary's log into the stream directory."""
        if self.copied:
            return
        listing = self._kubectl("exec", self.name, "-c", "keeper", "--", "ls", "-1", STATS, timeout_s=30)
        if listing.rc != 0:
            return
        for name in listing.stdout.split():
            self._copy(self.dir / name, "exec", self.name, "-c", "keeper", "--", "cat", f"{STATS}/{name}")
        self._copy(self.dir / "gen.log", "logs", self.name, "-c", "gen")
        self.copied = True

    def kill(self) -> bool:
        """The binary's calls are abandoned: its files are copied out, then the pod goes."""
        self.copy_out()
        res = self._kubectl("delete", "pod", self.name, "--grace-period=0", "--force", "--wait=false", timeout_s=60)
        self._delete_case_map()
        return res.rc == 0

    def remove(self) -> None:
        self.copy_out()
        self._kubectl("delete", "pod", self.name, "--grace-period=0", "--force", "--ignore-not-found", timeout_s=120)
        self._delete_case_map()
