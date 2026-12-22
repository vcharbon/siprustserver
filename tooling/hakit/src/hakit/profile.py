"""Typed view of a schema-valid run profile (`profile.v1`)."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import jsonval as jv
from .jsonval import Json
from .model import Scalar


@dataclass(frozen=True)
class Stream:
    name: str
    driver: str
    start: str
    shape: str
    scenario: str | None
    cps: float
    setup_deadline_s: float
    ring_s: float
    hold_s: float
    max_concurrent: int | None
    params: dict[str, Scalar]
    steps: list[tuple[float, float]] = field(default_factory=lambda: [])
    # `docker` on the generator network, or `pod` in the lab's namespace.
    placement: str = "docker"
    # `host:port` the calls go to instead of the lab's SIP target; a host that
    # is not an IPv4 address names a Service of the lab's namespace.
    target: str | None = None
    # The profile's `final_wait_s`: how long a caller who heard a provisional
    # waits for the final, from the INVITE; None: its setup deadline.
    final_wait_s: float | None = None

    @property
    def give_up_s(self) -> float:
        """How long the generator can wait for the INVITE's final."""
        return max(self.setup_deadline_s, self.final_wait_s or 0.0)

    def cps_at(self, load_s: float) -> float:
        """The offered rate `load_s` seconds after the load started."""
        rate = self.cps
        for at_s, cps in self.steps:
            if at_s <= load_s:
                rate = cps
        return rate

    def rate_between(self, from_s: float, to_s: float) -> float:
        """The lowest offered rate in force over [from_s, to_s] of the load."""
        return min([self.cps_at(from_s), *(cps for at_s, cps in self.steps if from_s < at_s <= to_s)])

    @property
    def peak_cps(self) -> float:
        return max([self.cps, *(cps for _, cps in self.steps)])


@dataclass(frozen=True)
class EventSpec:
    """One schedule entry: an incident (or several) and the budget of its window."""

    incidents: list[str]
    budget: str
    at_s: float | None
    stream: str | None
    params: Json
    target: Json
    duration_s: float | None
    expected_s: float | None
    settle_s: float | None
    # Seconds between one incident's inject step and the next's.
    stagger_s: float = 0.0
    # The window must measure Guaranteed (tiers.py).
    require_tier: bool = False

    @property
    def label(self) -> str:
        return "+".join(self.incidents)


@dataclass(frozen=True)
class Schedule:
    first_at_s: float | None
    interval_s: float | None
    cycle: list[EventSpec]
    at: list[EventSpec]
    # Why a call of this schedule may live through two windows; None: each
    # call meets one window at most (check.py refuses a tighter schedule).
    calls_span_windows: str | None = None


@dataclass(frozen=True)
class Preflight:
    min_free_memory_gib: float | None
    max_swap_used_gib: float | None
    min_free_disk_gib: float | None
    max_load_per_cpu: float | None
    # Host stress (host.py): refused before the load, and an interval of the
    # run past one of them is under stress; None takes the stated default.
    max_io_full_pct: float | None = None
    max_memory_full_pct: float | None = None
    max_swapin_pages_s: float | None = None


# SIP over UDP, and every later fragment of an IPv4 UDP datagram (no UDP header
# to match on), so a request larger than the MTU can be reassembled from the
# ring files.
CAPTURE_FILTER = "(udp and portrange 5060-5100) or (ip[9] = 17 and ip[6:2] & 0x1fff != 0)"


@dataclass(frozen=True)
class Capture:
    file_mb: int
    files: int
    filter: str
    nodes: str | None


@dataclass(frozen=True)
class CdrRequired:
    """A call never answered that must still have a CDR: its ending, and
    optionally its final's code, or the code whose final needs none (a refusal
    no call is born for)."""

    ending: str
    code: int | None = None
    except_code: int | None = None

    def matches(self, r: Json) -> bool:
        if jv.string(r, "ending") != self.ending or jv.opt_number(r, "answered_at_ms") is not None:
            return False
        final = jv.opt_int(r, "final_code")
        if self.code is not None and final != self.code:
            return False
        return self.except_code is None or final != self.except_code


@dataclass(frozen=True)
class LimiterSpec:
    """A call limiter every call of some streams holds, its cap, and how long
    after a window's close it must be back in its band (limiters.py)."""

    id: str
    cap: int
    streams: list[str]
    repair_s: float


@dataclass(frozen=True)
class OneAtATime:
    """Pods of a selector the run faults one at a time (one_at_a_time.py):
    the replicas ready before the load, and the spacing of two events aimed
    at them past the first one's recovery bound."""

    selector: str
    min_ready: int
    gap_s: float


@dataclass(frozen=True)
class BackupForget:
    """Pods whose peers stop naming one of them as a backup once it has been
    gone `after_s` (backup_forget.py)."""

    selector: str
    after_s: float


@dataclass(frozen=True)
class Placement:
    """Pods of a selector that must run on nodes of a node selector (placement.py)."""

    selector: str
    node_selector: str
    min_pods: int = 1


@dataclass(frozen=True)
class ReportMetric:
    """A series the run's report reads per window, per pod (report_metrics.py):
    a counter's `increase`, a gauge's `max`, or a histogram's `p50` or `p99`;
    as a tier read, the value above which the window is Degraded (None: only
    reported)."""

    metric: str
    read: str
    degraded_above: float | None = None
    # As a tier read, its own span up to the strike (None: the tier's).
    lookback_s: float | None = None


@dataclass(frozen=True)
class TierSpec:
    """How a window's tier is read at its strike (tiers.py)."""

    lookback_s: float
    reads: list[ReportMetric]


@dataclass(frozen=True)
class ZeroGauge:
    """A gauge every pod of `pods` (a label selector) must read 0 once the
    load ended (end_check.py); a pod faulted within `exempt_faulted_s` of the
    read is exempt."""

    metric: str
    pods: str
    exempt_faulted_s: float | None = None


@dataclass(frozen=True)
class EndCheck:
    wait_s: float
    zero: list[ZeroGauge]


@dataclass(frozen=True)
class Profile:
    name: str
    duration_s: float
    drain_s: float
    settle_s: float
    setup_slow_ms: float
    generator_stall_ms: float
    cdr_join: bool
    capture: Capture | None
    catalogs: list[str]
    preflight: Preflight
    streams: list[Stream]
    schedule: Schedule | None
    defaults: dict[str, Json]
    raw: Json = field(compare=False)
    cdr_required: list[CdrRequired] = field(default_factory=lambda: [])
    cdr_in_flight_s: float = 0.0
    # The share of a stream's calls, in percent, that may end without a record
    # and leave the run valid (reconcile.py).
    record_shortfall_pct: float = 0.1
    limiters: list[LimiterSpec] = field(default_factory=lambda: [])
    one_at_a_time: list[OneAtATime] = field(default_factory=lambda: [])
    backup_forget: list[BackupForget] = field(default_factory=lambda: [])
    report_metrics: list[ReportMetric] = field(default_factory=lambda: [])
    placement: list[Placement] = field(default_factory=lambda: [])
    tier: TierSpec | None = None
    end_check: EndCheck | None = None
    # The crash incidents whose windows owners.py checks.
    owner_check: list[str] = field(default_factory=lambda: [])

    def stream(self, name: str) -> Stream | None:
        return next((s for s in self.streams if s.name == name), None)


def _capture(d: Json | None) -> Capture | None:
    if d is None:
        return None
    return Capture(
        file_mb=jv.opt_int(d, "file_mb") or 100,
        files=jv.opt_int(d, "files") or 20,
        filter=jv.string(d, "filter", CAPTURE_FILTER),
        nodes=jv.opt_string(d, "nodes"),
    )


def _event(d: Json) -> EventSpec:
    one = jv.opt_string(d, "incident")
    return EventSpec(
        incidents=[one] if one is not None else jv.strings(d, "incidents"),
        budget=jv.string(d, "budget"),
        at_s=jv.opt_number(d, "at_s"),
        stream=jv.opt_string(d, "stream"),
        params=jv.obj(d, "params"),
        target=jv.obj(d, "target"),
        duration_s=jv.opt_number(d, "duration_s"),
        expected_s=jv.opt_number(d, "expected_s"),
        settle_s=jv.opt_number(d, "settle_s"),
        stagger_s=jv.number(d, "stagger_s", 0),
        require_tier=jv.opt_string(d, "require_tier") == "guaranteed",
    )


def _stream(d: Json, final_wait_s: float | None) -> Stream:
    mc = jv.opt_int(d, "max_concurrent")
    return Stream(
        name=jv.string(d, "name"),
        driver=jv.string(d, "driver"),
        start=jv.string(d, "start", "run"),
        shape=jv.string(d, "shape"),
        scenario=jv.opt_string(d, "scenario"),
        cps=jv.number(d, "cps"),
        setup_deadline_s=jv.number(d, "setup_deadline_s"),
        ring_s=jv.number(d, "ring_s", 0),
        hold_s=jv.number(d, "hold_s", 0),
        max_concurrent=mc,
        params=jv.scalars(d, "params"),
        steps=sorted((jv.number(s, "at_s"), jv.number(s, "cps")) for s in jv.objs(d, "steps")),
        placement=jv.string(d, "placement", "docker"),
        target=jv.opt_string(d, "target"),
        final_wait_s=final_wait_s,
    )


def _report_metric(d: Json) -> ReportMetric:
    return ReportMetric(
        metric=jv.string(d, "metric"),
        read=jv.string(d, "read"),
        degraded_above=jv.opt_number(d, "degraded_above"),
        lookback_s=jv.opt_number(d, "lookback_s"),
    )


def _tier(d: Json | None) -> TierSpec | None:
    if d is None:
        return None
    return TierSpec(lookback_s=jv.number(d, "lookback_s"), reads=[_report_metric(m) for m in jv.objs(d, "reads")])


def _end_check(d: Json | None) -> EndCheck | None:
    if d is None:
        return None
    zero = [
        ZeroGauge(jv.string(z, "metric"), jv.string(z, "pods"), jv.opt_number(z, "exempt_faulted_s")) for z in jv.objs(d, "zero")
    ]
    return EndCheck(wait_s=jv.number(d, "wait_s"), zero=zero)


def parse_profile(d: Json) -> Profile:
    sched_d = jv.opt_obj(d, "schedule")
    schedule = (
        None
        if sched_d is None
        else Schedule(
            first_at_s=jv.opt_number(sched_d, "first_at_s"),
            interval_s=jv.opt_number(sched_d, "interval_s"),
            cycle=[_event(e) for e in jv.objs(sched_d, "cycle")],
            at=[_event(e) for e in jv.objs(sched_d, "at")],
            calls_span_windows=jv.opt_string(sched_d, "calls_span_windows"),
        )
    )
    pf = jv.obj(d, "preflight")
    return Profile(
        name=jv.string(d, "name"),
        duration_s=jv.number(d, "duration_s"),
        drain_s=jv.number(d, "drain_s", 120),
        settle_s=jv.number(d, "settle_s", 60),
        setup_slow_ms=jv.number(d, "setup_slow_ms"),
        generator_stall_ms=jv.number(d, "generator_stall_ms", 500),
        cdr_join=jv.boolean(d, "cdr_join"),
        cdr_required=[
            CdrRequired(jv.string(m, "ending"), jv.opt_int(m, "code"), jv.opt_int(m, "except_code"))
            for m in jv.objs(d, "cdr_required")
        ],
        cdr_in_flight_s=jv.number(d, "cdr_in_flight_s", 0),
        record_shortfall_pct=jv.number(d, "record_shortfall_pct", 0.1),
        limiters=[
            LimiterSpec(jv.string(e, "id"), int(jv.number(e, "cap")), jv.strings(e, "streams"), jv.number(e, "repair_s"))
            for e in jv.objs(d, "limiters")
        ],
        one_at_a_time=[
            OneAtATime(jv.string(e, "selector"), int(jv.number(e, "min_ready", 2)), jv.number(e, "gap_s"))
            for e in jv.objs(d, "one_at_a_time")
        ],
        backup_forget=[BackupForget(jv.string(e, "selector"), jv.number(e, "after_s")) for e in jv.objs(d, "backup_forget")],
        capture=_capture(jv.opt_obj(d, "capture")),
        catalogs=jv.strings(d, "catalogs"),
        preflight=Preflight(
            min_free_memory_gib=jv.opt_number(pf, "min_free_memory_gib"),
            max_swap_used_gib=jv.opt_number(pf, "max_swap_used_gib"),
            min_free_disk_gib=jv.opt_number(pf, "min_free_disk_gib"),
            max_load_per_cpu=jv.opt_number(pf, "max_load_per_cpu"),
            max_io_full_pct=jv.opt_number(pf, "max_io_full_pct"),
            max_memory_full_pct=jv.opt_number(pf, "max_memory_full_pct"),
            max_swapin_pages_s=jv.opt_number(pf, "max_swapin_pages_s"),
        ),
        streams=[_stream(s, jv.opt_number(d, "final_wait_s")) for s in jv.objs(d, "streams")],
        schedule=schedule,
        defaults={k: jv.as_obj(v, k) for k, v in jv.obj(d, "defaults").items()},
        raw=d,
        report_metrics=[_report_metric(m) for m in jv.objs(d, "report_metrics")],
        tier=_tier(jv.opt_obj(d, "tier")),
        end_check=_end_check(jv.opt_obj(d, "end_check")),
        owner_check=jv.strings(jv.obj(d, "owner_check"), "incidents"),
        placement=[
            Placement(jv.string(p, "selector"), jv.string(p, "node_selector"), jv.opt_int(p, "min_pods") or 1)
            for p in jv.objs(d, "placement")
        ],
    )
