"""`summary.md`: the human rendering of a `verdict.json` (ADR-0049 §3.11).

The status and why first (each integrity finding, each impact found), then the
streams with their generator health, the unanswered calls by cause per stream
and for priority calls against the others, then per window its phases, facts,
recovery per stream and every class against its allowance, then the in-dialog
and unattributed impacts. A count of in-dialog findings counts each call once,
under its worst class (`judge.worst_per_call`).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from . import jsonval as jv
from .cdrjoin import CDR_MISMATCH
from .judge import worst_per_call
from .jsonval import Json
from .reconcile import tolerated
from .ringing import LOST_RINGING_FLOOR, LOST_RINGING_PCT, RINGING_LOST


def _t(ms: float) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%H:%M:%S.%f")[:-3]


def _key(r: Json) -> str:
    tag = "Retry-After" if r.get("retry_after") else None
    return " ".join(str(x) for x in (r.get("stream"), r.get("code"), r.get("reason"), tag) if x is not None and x != "")


def _impact(r: Json) -> str:
    secs = f" ({r['seconds']} s of offered rate)" if "seconds" in r else ""
    unit = " s" if r["class"] == "recovery" else ""
    mark = "FINDING" if r.get("finding") is True else "ok"
    if r["class"] in ("established", "quiet"):
        which, held = ("up at the strike", "up") if r["class"] == "established" else ("silent around the loss", "silent")
        stream = f" {r['stream']}" if "stream" in r else ""
        late = "".join(f", {r[k]} {k.replace('_', ' ')}" for k in ("late", "reconnected_late") if r.get(k))
        return (
            f"- `{r['class']}`{stream}: {r['count']} of the {r['calls']} calls {which} hurt{late} (at least "
            f"{r['min_calls']} {held}), allowed 0 — {mark}; a separate measure of calls the other rows and the "
            "in-dialog findings count, not added to them"
        )
    if r["class"] == RINGING_LOST:
        unread = f", {r['unread']} more of an unread owner" if r["unread"] else ""
        return (
            f"- `{r['class']}`: {r['count']} of the {r['calls']} calls in setup on the killed worker{unread} answered with "
            f"their ringing never heard, allowed {r['allowed']} ({LOST_RINGING_PCT} %, {LOST_RINGING_FLOOR} at least) — {mark}"
        )
    key = _key(r)
    line = f"- `{r['class']}`{' ' + key if key else ''}: {r['count']}{unit}{secs}, allowed {r['allowed']}{unit} — {mark}"
    if r["class"] == CDR_MISMATCH:
        line += "; a separate measure of calls `established` and the in-dialog findings may count, not added to them"
    return line


def _budget(w: Json) -> str:
    return f"budget `{w['budget']}`" if w["budget"] else "no budget (allows nothing)"


def _calls(n: int) -> str:
    return f"{n} call{'' if n == 1 else 's'}"


def _in_dialog_of(v: Json, event: str) -> dict[str, int]:
    """The calls with in-dialog impacts that name `event` among their
    candidate windows, each once under its worst class, by class and stream."""
    out: dict[str, int] = {}
    for i in worst_per_call(jv.objs(v, "in_dialog")):
        if event in jv.strings(i, "candidate_windows"):
            key = f"`{i['class']}` {i['stream']}"
            out[key] = out.get(key, 0) + 1
    return out


def _why(v: Json) -> list[str]:
    status = jv.string(v, "status")
    if status == "invalid":
        return [_integrity(i) for i in jv.objs(v, "integrity") if not tolerated(i)]
    out: list[str] = []
    for w in jv.objs(v, "windows"):
        out += [f"- window {w['event']}: {_impact(r)[2:]}" for r in jv.objs(w, "impacts") if r.get("finding") is True]
        dialog = _in_dialog_of(v, str(w["event"]))
        if dialog:
            listed = ", ".join(f"{k} x{n}" for k, n in sorted(dialog.items()))
            out.append(
                f"- window {w['event']} is a candidate of {_calls(sum(dialog.values()))} with in-dialog findings, "
                f"each under its worst class: {listed} — FINDING"
            )
    entries = jv.objs(v, "in_dialog")
    if entries:
        out.append(f"- {len(entries)} in-dialog findings on {_calls(len(worst_per_call(entries)))} in all")
    out += [f"- unattributed: {_impact(r)[2:]}" for r in jv.objs(v, "unattributed")]
    out += [f"- {_limiter(r)[2:]}" for r in jv.objs(v, "limiters")]
    end = jv.opt_obj(v, "end_check")
    if end is not None:
        out += [f"- end of the run: {line[2:]}" for line in _end_check(v)[1:] if line.endswith("FINDING")]
    return out or ["- every impact within its allowance, measurement intact"]


def _streams(v: Json) -> list[str]:
    out = [
        "| stream | shape | cps | calls | records | success | stalls (spoiled) |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in jv.objs(v, "streams"):
        stalls = jv.objs(s, "stalls")
        spoiled = sum(int(jv.number(x, "spoiled")) for x in stalls)
        out.append(
            f"| {s['stream']} | {s['shape']} | {s['cps']} | {s['calls']} | {s['records']} | {s['success']} "
            f"| {len(stalls)} ({spoiled}) |"
        )
    return out


CAUSE_COLUMNS = (
    ("expected", "expected ending"),
    ("refused", "refused (bare 503)"),
    ("silent_after_provisional", "a provisional, then no final"),
    ("setup_timeout", "no response, then the give-up"),
    ("cut", "cut / not released"),
    ("other", "other"),
)
CAUSE_NAMES = dict(CAUSE_COLUMNS)


def _cause_count(t: Json, cause: str) -> int:
    return sum(int(jv.number(c, "count")) for c in jv.objs(t, "causes") if c["cause"] == cause)


def _share(t: Json) -> str:
    share = t.get("answered_share")
    return "-" if not isinstance(share, (int, float)) else f"{share * 100:.4f}%"


def _tally_table(head: str, rows: list[tuple[str, Json]]) -> list[str]:
    cols = " | ".join(name for _, name in CAUSE_COLUMNS)
    out = [
        f"| {head} | calls | answered | {cols} | answered, refusals left out |",
        "|---" * (4 + len(CAUSE_COLUMNS)) + "|",
    ]
    for name, t in rows:
        counts = " | ".join(str(_cause_count(t, c)) for c, _ in CAUSE_COLUMNS)
        out.append(f"| {name} | {t['calls']} | {t['answered']} | {counts} | {_share(t)} |")
    return out


def _places(c: Json) -> str:
    """A cause row's count by where, the largest first."""
    where = sorted(jv.as_obj(c["where"]).items(), key=lambda kv: (-int(str(kv[1])), kv[0]))
    return ", ".join(f"{k} {n}" for k, n in where)


def _where(name: str, t: Json) -> list[str]:
    """One line per name: each cause and detail with its count by where."""
    parts: list[str] = []
    for c in jv.objs(t, "causes"):
        detail = "" if c["cause"] in ("setup_timeout", "silent_after_provisional") else f" {c['detail']}"
        parts.append(f"{CAUSE_NAMES[str(c['cause'])]}{detail}: {c['count']} ({_places(c)})")
    return [f"- {name}: {'; '.join(parts)}"] if parts else []


def _unanswered(v: Json) -> list[str]:
    streams = jv.objs(jv.obj(v, "unanswered"), "streams")
    out = [
        "Every call that did not end answered, in exactly one cause. A refusal is a bare 503 whose setup "
        "overlaps a window whose budget allows one; a 503 with a Retry-After is `other`. Where is the incident "
        "kind of that window, or `outside`.",
        "",
        *_tally_table("stream", [(str(s["stream"]), s) for s in streams]),
        "",
    ]
    lines = [ln for s in streams for ln in _where(str(s["stream"]), s)]
    return out + (lines or ["- every call answered"])


def priority_verdict(group: Json | None) -> str:
    if group is None or not jv.strings(group, "streams"):
        return "No `run` stream places priority calls."
    said = {
        "refused": "refused with a bare 503",
        "silent_after_provisional": "left with a provisional and no final",
        "setup_timeout": "timed out",
        "cut": "cut or never released",
    }
    other = [c for c in jv.objs(group, "causes") if c["cause"] == "other"]
    n_other = sum(int(jv.number(c, "count")) for c in other)
    if not any(_cause_count(group, c) for c in said) and not n_other:
        return "No priority call was refused with a bare 503, left with a provisional and no final, timed out, cut or ended otherwise."
    parts: list[str] = []
    for cause, what in said.items():
        rows = [c for c in jv.objs(group, "causes") if c["cause"] == cause]
        n = sum(int(jv.number(c, "count")) for c in rows)
        parts.append(f"{n} {what} ({'; '.join(_places(c) for c in rows)})" if n else f"none {what}")
    if n_other:
        details = "; ".join(f"{c['detail']}: {_places(c)}" for c in other)
        parts[-1] += f", and {n_other} ended otherwise ({details})"
    return f"Priority calls: {', '.join(parts)}."


def _priority(v: Json) -> list[str]:
    groups = {str(g["group"]): g for g in jv.objs(jv.obj(v, "unanswered"), "groups")}
    prio, others = groups.get("priority"), groups.get("others")
    named = [(n, g) for n, g in (("priority", prio), ("others", others)) if g is not None]
    members = {n: ", ".join(jv.strings(g, "streams")) or "none" for n, g in named}
    out = [
        f"Priority streams (`Resource-Priority`, RFC 4412): {members.get('priority', 'none')}. "
        f"Others: {members.get('others', 'none')}. Streams an incident starts are in neither.",
        "",
        *_tally_table("group", named),
        "",
    ]
    out += [ln for n, g in named for ln in _where(n, g)]
    return out + ["", priority_verdict(prio)]


def _findings(w: Json, dialog: dict[str, int]) -> str:
    """The window's findings as its heading counts them: those against its
    allowances, then the in-dialog findings that name it a candidate."""
    against = f"{w['findings']} findings against its allowances"
    return f"{against}, candidate of {_calls(sum(dialog.values()))} with in-dialog findings" if dialog else against


def _window(w: Json, dialog: dict[str, int]) -> list[str]:
    out = [
        f"### {w['event']} ({w['source']}, {w['status']}, {_budget(w)}): "
        f"{_t(jv.number(w, 'opened_at_ms'))} to {_t(jv.number(w, 'closed_at_ms'))}, {_findings(w, dialog)}",
        "",
    ]
    out += [f"- {_t(jv.number(p, 'at_ms'))} {p['step']} {p['phase']}" for p in jv.objs(w, "phases")]
    for step, by_exe in jv.obj(w, "facts").items():
        for exe, facts in jv.as_obj(by_exe).items():
            out.append(f"- facts of {step} {exe}: `{json.dumps(facts, sort_keys=True)}`")
    for r in jv.objs(w, "recovery"):
        got = r.get("recovery_s")
        out.append(f"- {r['stream']} back {'never' if got is None else f'{got} s after healed'}")
    rows = jv.objs(w, "impacts")
    out += [_impact(r) for r in rows] or ["- no impact"]
    out += [f"- in-dialog {k}: {_calls(n)} (this window a candidate) — FINDING" for k, n in sorted(dialog.items())]
    out += [_metric(m) for m in jv.objs(w, "metrics")]
    own = jv.opt_obj(w, "owners")
    if own is not None:
        struck = ", ".join(jv.strings(own, "struck")) or "none"
        if own["unread"] is True:
            out.append(f"- owners (struck {struck}): unread, no capture or no target")
        else:
            foreign = jv.objs(own, "foreign")
            out.append(
                f"- owners (struck {struck}): {own['impacted']} impacted calls, {own['unknown']} not in the capture, "
                f"{own['unrouted']} never routed, {len(foreign)} listed owned elsewhere"
            )
            out += [f"  - {f['call_id']} `{f['class']}` owned by {f['primary']}/{f['backup']}" for f in foreign]
    tier = jv.opt_obj(w, "tier")
    if tier is not None:
        by = jv.strings(tier, "degraded_by")
        why = f" ({', '.join(by)} above its bound)" if by else ""
        out.append(f"- tier at {_t(jv.number(tier, 'strike_ms'))}: **{tier['label']}**{why}")
        out += [_metric(m) for m in jv.objs(tier, "reads")]
    out.append("")
    return out


def _end_check(v: Json) -> list[str]:
    end = jv.opt_obj(v, "end_check")
    if end is None:
        return ["- not read"]
    out = [f"- read at {_t(jv.number(end, 'read_at_ms'))}"]
    for g in jv.objs(end, "gauges"):
        held = jv.objs(g, "held")
        if "error" in g:
            state = f"unread: {g['error']}"
        elif not jv.obj(g, "pods"):
            state = "no series"
        else:
            state = ", ".join(f"{h['pod']} {float(str(h['value'])):g}{' (faulted, exempt)' if h['exempt'] else ''}" for h in held)
            state = state or "0 on every pod"
            absent = jv.strings(g, "absent")
            state += f"; no series on {', '.join(absent)}" if absent else ""
        out.append(f"- `{g['metric']}`: {state}{' — FINDING' if g['finding'] is True else ''}")
    return out


def _metric(m: Json) -> str:
    if "pods" not in m:
        return f"- read `{m['metric']}` ({m['read']}): {m.get('error')}"
    pods = jv.obj(m, "pods")
    read = ", ".join(f"{p} {float(str(v)):g}" for p, v in sorted(pods.items())) or "no series"
    return f"- read `{m['metric']}` ({m['read']}): {read}"


def render(v: Json) -> str:
    out = [
        f"# {jv.string(v, 'run')}",
        "",
        f"Profile `{jv.string(v, 'profile')}`, status **{jv.string(v, 'status')}**, "
        f"{_t(jv.number(v, 'started_at_ms'))} to {_t(jv.number(v, 'ended_at_ms'))} UTC.",
        "",
        "## Why",
        "",
        *_why(v),
        "",
        "## Streams",
        "",
        *_streams(v),
        "",
        "## Unanswered calls",
        "",
        *_unanswered(v),
        "",
        "## Priority calls",
        "",
        *_priority(v),
        "",
        "## Windows",
        "",
    ]
    for w in jv.objs(v, "windows"):
        out += _window(w, _in_dialog_of(v, str(w["event"])))
    out += ["## In-dialog impacts", ""]
    out += [
        f"- `{i['class']}` {i['stream']} {i['call_id']} at {_t(jv.number(i, 'at_ms'))}, "
        f"windows {', '.join(jv.strings(i, 'candidate_windows'))}"
        for i in jv.objs(v, "in_dialog")
    ] or ["- none"]
    out += ["", "## Unattributed", ""]
    out += [_impact(r) for r in jv.objs(v, "unattributed")] or ["- none"]
    out += ["", "## Limiters", ""]
    out += [_limiter(r) for r in jv.objs(v, "limiters")] or ["- every limiter in its band"]
    out += ["", "## End of the run", ""]
    out += _end_check(v)
    out += ["", "## Integrity", ""]
    out += [_integrity(i) for i in jv.objs(v, "integrity")] or ["- none"]
    return "\n".join(out) + "\n"


def _limiter(r: Json) -> str:
    cap, high = (float(str(b)) for b in jv.lst(r, "bound"))
    medians = ", ".join(f"{float(str(m)):g}" for m in jv.lst(r, "medians"))
    maxima = ", ".join(f"{float(str(m)):g}" for m in jv.lst(r, "maxima"))
    where = f"window {r['window']}" if r.get("window") else "outside every window"
    return (
        f"- `{r['kind']}` ({r['severity']}) limiter {r['limiter']} ({', '.join(jv.strings(r, 'streams'))}) "
        f"{_t(jv.number(r, 'from_ms'))} to {_t(jv.number(r, 'to_ms'))}, {where}: minute maxima {maxima}, "
        f"medians {medians}, cap {cap:g}, median allowed {high:g} — FINDING"
    )


def _integrity(i: Json) -> str:
    if i["kind"] == "host_under_stress":
        return f"- `host_under_stress`: {i['detail']}"
    ids = jv.strings(i, "call_ids")
    calls = f" (calls {', '.join(ids[:5])}{', …' if len(ids) > 5 else ''})" if ids else ""
    return f"- `{i['kind']}` {i.get('stream') or i.get('event') or ''}: {i['detail']}{calls}"
