/**
 * `tooling/siprig/content-mtimes <tree> <target>`: each path of the tree gets
 * the modification time at which the target first held its present content, so
 * that cargo's freshness check, which reads modification times, reads content.
 * A tree whose files are older on disk than the target's last build, and differ
 * from what it built, is rebuilt: the case of two checkouts copied in turn to
 * one path over one cache mount.
 */
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { KIT_DIR, lay, tree } from "./kit-harness.ts"

const STEP = path.join(KIT_DIR, "content-mtimes")

const made: Array<string> = []
afterAll(() => made.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true })))

/** A temporary tree of `files`, removed after the suite. */
const scratchTree = (files: Parameters<typeof tree>[0] = {}): string => {
  const dir = tree(files)
  made.push(dir)
  return dir
}

/** `content-mtimes <dir> <dir>/target`: its exit status and stderr. */
const step = (dir: string) => {
  const out = spawnSync(STEP, [dir, path.join(dir, "target")], { encoding: "utf8" })
  return { status: out.status, stderr: out.stderr }
}

/** The modification time of `file`, in nanoseconds. */
const mtime = (file: string): bigint => fs.statSync(file, { bigint: true }).mtimeNs

/** A time long before any build: what a copy of an old checkout carries. */
const OLD = new Date("2001-02-03T04:05:06Z")

const aged = (...files: ReadonlyArray<string>) => {
  for (const file of files) fs.utimesSync(file, OLD, OLD)
}

/** `file` dated `hours` ahead of the clock: an output of a build a clock set ahead wrote. */
const ahead = (file: string, hours: number) => {
  const later = new Date(Date.now() + hours * 3_600_000)
  fs.utimesSync(file, later, later)
}

describe("content-mtimes gives each path the time its content was first built at", () => {
  /** A tree with two sources and a target holding one output dated ahead of the clock, the step run once over it. */
  const once = () => {
    const dir = scratchTree({ "src/a.rs": "a\n", "src/b.rs": "b\n", "target/out": "built\n" })
    ahead(path.join(dir, "target/out"), 1)
    const first = step(dir)
    return { dir, first, a: path.join(dir, "src/a.rs"), b: path.join(dir, "src/b.rs"), out: path.join(dir, "target/out") }
  }

  it("gives every path of a tree it never saw a time later than every file of the target, the clock's or not", () => {
    const { a, b, first, out } = once()
    expect({ status: first.status, aLater: mtime(a) > mtime(out), same: mtime(a) === mtime(b) })
      .toEqual({ status: 0, aLater: true, same: true })
  })

  it("keeps the time of a file whose content it holds, whatever time the copy carries", () => {
    const { a, b, dir } = once()
    const given = mtime(a)
    aged(a, b)
    expect({ status: step(dir).status, a: mtime(a), b: mtime(b) }).toEqual({ status: 0, a: given, b: given })
  })

  it("gives a changed file older on disk than the last build a time later than that build", () => {
    const { a, b, dir } = once()
    const given = mtime(a)
    fs.writeFileSync(b, "b changed\n")
    lay(dir, { "target/rebuilt": "built again\n" })
    ahead(path.join(dir, "target/rebuilt"), 2)
    aged(a, b)
    expect(step(dir).status).toBe(0)
    expect({ a: mtime(a), bLater: mtime(b) > mtime(path.join(dir, "target/rebuilt")) }).toEqual({ a: given, bLater: true })
  })

  it("gives a content it built before, then replaced, a time later than the build in between: the record holds the last content only", () => {
    const { b, dir } = once()
    fs.writeFileSync(b, "b changed\n")
    step(dir)
    const between = path.join(dir, "target/between")
    lay(dir, { "target/between": "built from the change\n" })
    ahead(between, 2)
    fs.writeFileSync(b, "b\n")
    aged(b)
    expect({ status: step(dir).status, later: mtime(b) > mtime(between) }).toEqual({ status: 0, later: true })
  })

  it("gives a directory a time later than the last build when an entry goes, and leaves the target's files as they are", () => {
    const { a, dir } = once()
    const directory = path.join(dir, "src")
    const between = path.join(dir, "target/between")
    lay(dir, { "target/between": "built\n" })
    ahead(between, 2)
    const output = mtime(between)
    fs.rmSync(a)
    aged(directory)
    expect({ status: step(dir).status, later: mtime(directory) > output, output: mtime(between) })
      .toEqual({ status: 0, later: true, output })
  })

  it("gives a file of the target deep in its tree, ahead of the clock, a time below every changed path's", () => {
    const { b, dir } = once()
    const deep = path.join(dir, "target/release/.fingerprint/said-0123/invoked.timestamp")
    lay(dir, { "target/release/.fingerprint/said-0123/invoked.timestamp": "" })
    ahead(deep, 3)
    fs.writeFileSync(b, "b changed\n")
    aged(b)
    expect({ status: step(dir).status, later: mtime(b) > mtime(deep) }).toEqual({ status: 0, later: true })
  })

  it("replaces a link to a file of the tree by a copy of that file, so a link is never an input", () => {
    const dir = scratchTree({ "src/first.rs": "first\n", "src/lib.rs": { link: "first.rs" } })
    const lib = path.join(dir, "src/lib.rs")
    expect({ status: step(dir).status, link: fs.lstatSync(lib).isSymbolicLink(), text: fs.readFileSync(lib, "utf8") })
      .toEqual({ status: 0, link: false, text: "first\n" })
  })

  for (const [named, target] of [
    ["dangles", "nowhere.rs"],
    ["leads out of the tree", "/etc/hostname"],
    ["leads into the target", "../target/out"]
  ] as const) {
    it(`refuses a link that ${named}, exit 1, naming it, and changes no time`, () => {
      const dir = scratchTree({ "src/a.rs": "a\n", "src/lib.rs": { link: target }, "target/out": "built\n" })
      aged(path.join(dir, "src/a.rs"))
      const out = step(dir)
      expect({ status: out.status, named: out.stderr.includes("src/lib.rs"), a: mtime(path.join(dir, "src/a.rs")) })
        .toEqual({ status: 1, named: true, a: BigInt(OLD.getTime()) * 1_000_000n })
    })
  }

  it("refuses a link that names a directory, saying so, and replaces no other link", () => {
    const dir = scratchTree({ "src/a.rs": "a\n", "src/d/b.rs": "b\n", "src/dl": { link: "d" }, "src/good.rs": { link: "a.rs" } })
    const out = step(dir)
    expect({ status: out.status, said: out.stderr.includes("src/dl names a directory"), good: fs.lstatSync(path.join(dir, "src/good.rs")).isSymbolicLink() })
      .toEqual({ status: 1, said: true, good: true })
  })

  it("checks every link before it replaces one: the good link stays a link whichever of the two the walk meets first", () => {
    const kept = ([["a.rs", "nowhere.rs"], ["nowhere.rs", "a.rs"]] as const).map(([one, two]) => {
      const dir = scratchTree({ "src/a.rs": "a\n", "src/one.rs": { link: one }, "src/two.rs": { link: two } })
      const good = path.join(dir, one === "a.rs" ? "src/one.rs" : "src/two.rs")
      return { status: step(dir).status, link: fs.lstatSync(good).isSymbolicLink() }
    })
    expect(kept).toEqual([{ status: 1, link: true }, { status: 1, link: true }])
  })

  it("refuses a tree that is no directory, exit 2", () => {
    const out = spawnSync(STEP, ["/nonexistent/tree", "/nonexistent/target"], { encoding: "utf8" })
    expect({ status: out.status, named: out.stderr.includes("/nonexistent/tree") }).toEqual({ status: 2, named: true })
  })
})

describe("cargo over two trees copied in turn to one path, the second older on disk", () => {
  /** A library whose `said()` returns `said`. */
  const libSaying = (said: string) => `pub fn said() -> &'static str {\n    "${said}"\n}\n`

  /** The tree at `dir` made a crate whose binary prints `said`, its files dated `OLD`. */
  const crate = (dir: string, said: string) => {
    fs.rmSync(path.join(dir, "src"), { recursive: true, force: true })
    lay(dir, {
      "Cargo.toml": "[package]\nname = \"said\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
      "src/lib.rs": libSaying(said),
      "src/main.rs": "fn main() {\n    println!(\"{}\", said::said());\n}\n"
    })
    aged(path.join(dir, "Cargo.toml"), path.join(dir, "src/lib.rs"), path.join(dir, "src/main.rs"))
  }

  /** The crate at `dir` built into `dir/target`, the step first where `withStep`; what its binary prints. */
  const built = (dir: string, withStep: boolean): string => {
    if (withStep) expect(step(dir).status).toBe(0)
    const build = spawnSync("cargo", ["build", "--quiet", "--offline", "--target-dir", path.join(dir, "target")], {
      cwd: dir,
      encoding: "utf8"
    })
    if (build.status !== 0) throw new Error(`cargo build: ${build.stderr}`)
    return spawnSync(path.join(dir, "target/debug/said"), { encoding: "utf8" }).stdout.trim()
  }

  it("without the step, takes the first tree's build for the second's", () => {
    const dir = scratchTree()
    crate(dir, "first")
    built(dir, false)
    crate(dir, "second")
    expect(built(dir, false)).toBe("first")
  }, 120_000)

  it("with the step, builds the content a retargeted link names", () => {
    const dir = scratchTree()
    /** The tree as a checkout whose `src/lib.rs` links to `target`, its two candidates dated `OLD`. */
    const linkedTo = (target: string) => {
      crate(dir, "unused")
      fs.rmSync(path.join(dir, "src/lib.rs"))
      lay(dir, { "src/first.rs": libSaying("first"), "src/second.rs": libSaying("second"), "src/lib.rs": { link: target } })
      aged(path.join(dir, "src/first.rs"), path.join(dir, "src/second.rs"))
    }
    linkedTo("first.rs")
    const first = built(dir, true)
    linkedTo("second.rs")
    expect([first, built(dir, true)]).toEqual(["first", "second"])
  }, 120_000)

  it("with the step, builds the second tree's crate, then the first's again", () => {
    const dir = scratchTree()
    crate(dir, "first")
    const first = built(dir, true)
    crate(dir, "second")
    const second = built(dir, true)
    crate(dir, "first")
    expect([first, second, built(dir, true)]).toEqual(["first", "second", "first"])
  }, 120_000)
})
