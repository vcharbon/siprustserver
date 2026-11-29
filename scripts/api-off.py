#!/usr/bin/env python3
"""The public API of the engine's crates built without the `media` feature,
against a base revision's (`just api-off`, docs/glossary/media-relay.md).

  api-off.py [--base REF] [--toolchain CHANNEL]

Each crate of `CRATES` is documented as rustdoc JSON twice: from this
checkout, and from REF's tree, which `git archive` writes under
`target/api-off/base-src/`. Each run is `cargo rustdoc -p <crate> --lib`
alone, so no member that turns the feature on is in its graph, under the
nightly CHANNEL (by default the one `fuzz/rust-toolchain.toml` pins: rustdoc's
JSON output is unstable) and a target directory of each tree's own,
`target/api-off/{base,head}-target/`, so no build reads the other's
artifacts, `#[doc(hidden)]` items included. Each JSON becomes one line per public item
and public path (`items`): the path, the item's kind, its visibility and its
signature with every id, span, doc and child list stripped and every type
named by its public path, so two builds' lines differ only where their
public API does, wherever an item is defined. The lines are written to
`target/api-off/{base,head}/<crate>.items`.

Every line one build has and the other has not is printed, `-` for the
base's and `+` for this checkout's. An item that `api-off.allow` names, or
an item under it, may differ, an impl lying under the type it is for; any
other fails.

Exit 0 when every difference is allowed, 1 when one is not, 2 when the
toolchain is missing or a build fails.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOW = os.path.join(ROOT, "scripts", "api-off.allow")
CRATES = ("sip-message", "b2bua-core", "b2bua", "b2bua-sdk", "b2bua-harness")

DROP = {"id", "span", "docs", "attrs", "links", "deprecation", "items", "fields",
        "variants", "impls", "implementations", "blanket_impl", "crate_id",
        "is_stripped", "has_stripped_fields", "synthetic"}


def strip(value, name_of):
    """`value` with every key of `DROP` removed, each list of ids alone
    replaced by its length, and each path that names an item by its id
    replaced by `name_of(id)` where that knows it: what two builds of one
    item share, however the source spells a type."""
    if isinstance(value, dict):
        out = {k: strip(v, name_of) for k, v in value.items() if k not in DROP}
        if isinstance(value.get("path"), str) and value.get("id") is not None:
            out["path"] = name_of(value["id"]) or value["path"]
        return out
    if isinstance(value, list):
        if value and all(isinstance(v, int) or v is None for v in value):
            return f"{len(value)} ids"
        return [strip(v, name_of) for v in value]
    return value


def render(value, name_of):
    """`value` stripped, as one line of JSON with its keys sorted."""
    return json.dumps(strip(value, name_of), sort_keys=True, separators=(",", ":"))


def reachable(doc):
    """Every public path of `doc`'s crate, from its root through public
    modules and re-exports, keyed by the id of the item it reaches: a
    re-export of an item `doc` holds reaches that item, one of an item it
    does not hold reaches the re-export itself."""
    index = doc["index"]
    reach = {}
    walked = set()

    def arrive(item_id, path):
        reach.setdefault(item_id, set()).add(path)
        if "module" in index[item_id].get("inner", {}):
            walk(item_id, path)

    def walk(module_id, prefix):
        if (module_id, prefix) in walked or prefix.count("::") > 32:
            return
        walked.add((module_id, prefix))
        for child in index[module_id]["inner"]["module"].get("items", []):
            child_id = str(child)
            item = index.get(child_id)
            if item is None or item.get("visibility") != "public":
                continue
            use = item.get("inner", {}).get("use")
            if use is None:
                arrive(child_id, f"{prefix}::{item.get('name')}")
                continue
            target = None if use.get("id") is None else str(use["id"])
            if target not in index:
                arrive(child_id, f"{prefix}::{use['name']}")
            elif use.get("is_glob"):
                if "module" in index[target].get("inner", {}):
                    walk(target, prefix)
                else:
                    arrive(child_id, f"{prefix}::{use['name']}")
            else:
                arrive(target, f"{prefix}::{use['name']}")

    root = str(doc["root"])
    walk(root, index[root]["name"])
    return reach


def children_of(kind, body):
    """The ids of the items `body`, an item of `kind`, holds: fields,
    variants, impls and associated items."""
    children = []
    if kind == "struct":
        shape = body.get("kind", {})
        if isinstance(shape, dict):
            plain = shape.get("plain") or {}
            children += plain.get("fields", []) if isinstance(plain, dict) else []
            children += [c for c in (shape.get("tuple") or []) if c is not None]
        children += body.get("impls", [])
    elif kind == "enum":
        children += body.get("variants", []) + body.get("impls", [])
    elif kind == "variant":
        shape = body.get("kind", {})
        if isinstance(shape, dict):
            fields = shape.get("struct") or {}
            children += fields.get("fields", []) if isinstance(fields, dict) else []
            children += [c for c in (shape.get("tuple") or []) if c is not None]
    elif kind in ("impl", "trait"):
        children += body.get("items", [])
    elif kind == "union":
        children += body.get("fields", []) + body.get("impls", [])
    return children


def items(doc):
    """The public items of `doc`, a crate's rustdoc JSON, one sorted line
    each: `<path> | <kind> | <visibility> | <signature>`. An item a public
    path reaches (`reachable`) has a line per such path, wherever it is
    defined; any other is named by its parent's label and its name, an impl
    by its trait and its type, and an item neither reaches by its definition
    path. A re-export of an item the crate holds, and a module no public
    path reaches, has no line of its own."""
    index, paths = doc["index"], doc["paths"]
    root_crate = index[str(doc["root"])]["crate_id"]
    reach = reachable(doc)
    named = {item_id: min(found, key=lambda p: (p.count("::"), p))
             for item_id, found in reach.items()}

    def name_of(item_id):
        item_id = str(item_id)
        if item_id in named:
            return named[item_id]
        if item_id in paths:
            return "::".join(paths[item_id]["path"])
        return None

    parent = {}
    for item_id, item in index.items():
        for kind, body in item.get("inner", {}).items():
            if isinstance(body, dict):
                for child in children_of(kind, body):
                    parent.setdefault(str(child), item_id)

    def label(item_id, depth=0):
        if item_id in named:
            return named[item_id]
        if item_id in paths and paths[item_id]["crate_id"] == root_crate:
            return "::".join(paths[item_id]["path"])
        item = index.get(item_id)
        if item is None or depth > 8:
            return f"?{item_id}"
        inner = item.get("inner", {})
        if "impl" in inner:
            body = inner["impl"]
            trait = render(body["trait"], name_of) if body.get("trait") else "inherent"
            return f"impl[{trait}]for[{render(body.get('for'), name_of)}]"
        up = parent.get(item_id)
        name = item.get("name") or "_"
        return f"{label(up, depth + 1)}::{name}" if up else name

    lines = set()
    for item_id, item in index.items():
        if item.get("crate_id") != root_crate:
            continue
        inner = item.get("inner", {})
        kind = next(iter(inner), "?")
        if kind == "impl" and inner["impl"].get("is_synthetic"):
            continue
        if kind in ("use", "module") and item_id not in reach:
            continue
        signature = render(inner, name_of)
        for path in sorted(reach.get(item_id, ())) or [label(item_id)]:
            lines.add(f"{path} | {kind} | {item.get('visibility')} | {signature}")
    return sorted(lines)


def item_path(line):
    """The path an item line of `items` names."""
    return line.split(" | ", 1)[0]


def read_allow(path):
    """The item paths an allow list names: one per line, `#` starting a
    comment line."""
    with open(path, encoding="utf-8") as allow:
        return [line.strip() for line in allow if line.strip() and not line.lstrip().startswith("#")]


def impl_subject(path):
    """The path an impl's line lies under: the type the impl is for, followed
    by the impl's item for an item's line (`impl[T]for[X]::f` lies under
    `X::f`); None for a line that names no impl, or an impl for no named
    type."""
    if not path.startswith("impl["):
        return None
    start, end = path.find("]for["), path.rfind("]")
    if start < 0 or end < start:
        return None
    try:
        target = json.loads(path[start + len("]for["):end])
    except ValueError:
        return None
    resolved = target.get("resolved_path") if isinstance(target, dict) else None
    if not isinstance(resolved, dict) or "path" not in resolved:
        return None
    return resolved["path"] + path[end + 1:]


def allowed(path, allow):
    """Whether the item at `path` may differ: the allow list names it or an
    item it lies under; an impl lies under the type it is for."""
    subject = impl_subject(path)
    candidates = [path] if subject is None else [path, subject]
    return any(candidate == entry or candidate.startswith(entry + "::")
               for candidate in candidates for entry in allow)


def compare(base, head, allow):
    """The lines only `base` has and those only `head` has, each sorted and
    paired with whether its item may differ."""
    base_set, head_set = set(base), set(head)
    removed = [(line, allowed(item_path(line), allow)) for line in sorted(base_set - head_set)]
    added = [(line, allowed(item_path(line), allow)) for line in sorted(head_set - base_set)]
    return removed, added


def pinned_toolchain():
    """The nightly channel `fuzz/rust-toolchain.toml` pins."""
    with open(os.path.join(ROOT, "fuzz", "rust-toolchain.toml"), "rb") as pin:
        return tomllib.load(pin)["toolchain"]["channel"]


def has_toolchain(channel):
    """Whether rustup holds `channel`'s rustdoc."""
    probe = subprocess.run(["rustup", "run", channel, "rustdoc", "--version"],
                           capture_output=True, text=True)
    return probe.returncode == 0


def base_tree(ref, dest):
    """`ref`'s tree written to `dest`, emptied first; files keep the commit's
    time, so a second run over one ref rebuilds nothing."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    archive = subprocess.Popen(["git", "-C", ROOT, "archive", "--format=tar", ref],
                               stdout=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=archive.stdout, mode="r|") as tar:
            tar.extractall(dest, filter="data")
    except tarfile.ReadError:
        archive.wait()
        return False
    return archive.wait() == 0


def document(tree, crate, channel, target_dir, keep):
    """`crate`'s rustdoc JSON built from `tree` under `target_dir`, `tree`'s
    own, and copied to `keep`, or None when the build fails. The file is
    removed first: cargo documents a crate whose JSON is missing again,
    however fresh, and the file read is this build's."""
    env = dict(os.environ, RUSTUP_TOOLCHAIN=channel)
    built = os.path.join(target_dir, "doc", crate.replace("-", "_") + ".json")
    if os.path.exists(built):
        os.remove(built)
    build = subprocess.run(
        ["cargo", "rustdoc", "-p", crate, "--lib", "--target-dir", target_dir,
         "--", "-Z", "unstable-options", "--output-format", "json",
         "--document-hidden-items"],
        cwd=tree, env=env)
    if build.returncode != 0 or not os.path.exists(built):
        return None
    os.makedirs(os.path.dirname(keep), exist_ok=True)
    shutil.copyfile(built, keep)
    with open(keep, encoding="utf-8") as doc:
        return json.load(doc)


def write_items(path, lines):
    """`lines` written to `path`, one per line."""
    with open(path, "w", encoding="utf-8") as out:
        out.writelines(line + "\n" for line in lines)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="origin/develop")
    parser.add_argument("--toolchain", default=None)
    args = parser.parse_args(argv)
    channel = args.toolchain or pinned_toolchain()
    if not has_toolchain(channel):
        print(f"api-off: no rustdoc for {channel}: rustup toolchain install {channel} "
              "--profile minimal", file=sys.stderr)
        return 2
    work = os.path.join(ROOT, "target", "api-off")
    base_src = os.path.join(work, "base-src")
    if not base_tree(args.base, base_src):
        print(f"api-off: git archive of {args.base} failed", file=sys.stderr)
        return 2
    allow = read_allow(ALLOW)
    refused = 0
    report = []
    for crate in CRATES:
        lines = {}
        for side, tree in (("base", base_src), ("head", ROOT)):
            keep = os.path.join(work, side, crate + ".json")
            target_dir = os.path.join(work, side + "-target")
            doc = document(tree, crate, channel, target_dir, keep)
            if doc is None:
                print(f"api-off: the rustdoc of {crate} from {side} failed", file=sys.stderr)
                return 2
            lines[side] = items(doc)
            write_items(os.path.join(work, side, crate + ".items"), lines[side])
        removed, added = compare(lines["base"], lines["head"], allow)
        outside = sum(not ok for _, ok in removed + added)
        refused += outside
        report.append(f"api-off: {crate}: {len(removed) + len(added)} lines differ, "
                      f"{outside} outside the allow list")
        for sign, diff in (("-", removed), ("+", added)):
            report += [f"{sign} {'allowed ' if ok else ''}{line}" for line, ok in diff]
    print("\n".join(report))
    if refused:
        print(f"api-off: {refused} lines differ outside {os.path.relpath(ALLOW, ROOT)}",
              file=sys.stderr)
        return 1
    print(f"api-off: ok, against {args.base}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
