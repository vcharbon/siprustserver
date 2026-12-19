/**
 * The kit's front door (`tooling/siprig/kit pack`). A pack manifest it cannot
 * honour is refused before any build starts, the pack read as the image
 * receives it (its checkout's tracked and untracked files, no ignored one):
 * docker is never called, the exit status is 2 and stderr names the key. A
 * manifest it can honour reaches one `docker build` of the pack's image from
 * the base image named, whose context holds the pack's tree, its binaries
 * with every link followed, its stamp and the wrapper written for the image.
 */
import * as fs from "node:fs"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { checkout, fakeDocker, filesUnder, git, kit, kitPack, lay, manifest, tree } from "./kit-harness.ts"

/** What a refused `kit pack` shows: its status, whether stderr names `key`, and docker's calls. */
const refusal = (out: { readonly status: number | null; readonly stderr: string }, key: string, calls: ReadonlyArray<string>) => ({
  status: out.status,
  named: out.stderr.includes(`${key}:`),
  calls
})

const REFUSED = { status: 2, named: true, calls: [] }

describe("kit pack refuses before docker is called, naming the key", () => {
  it("refuses an unknown key", () => {
    const docker = fakeDocker()
    const out = kitPack(tree({ "pack.toml": manifest(`[image]\npython = "3.13"`) }), docker)
    expect(refusal(out, "image.python", docker.calls())).toEqual(REFUSED)
  })

  it("refuses a missing binaries directory", () => {
    const docker = fakeDocker()
    const out = kitPack(tree({ "pack.toml": manifest(`[image]\nbinaries = "./bin"`) }), docker)
    expect(refusal(out, "image.binaries", docker.calls())).toEqual(REFUSED)
  })

  it("refuses a setup command its checkout ignores, which the image would not hold", () => {
    const docker = fakeDocker()
    const dir = checkout("main", {
      "pack.toml": manifest(`[image]\nsetup = "./image/setup"`),
      ".gitignore": "image/setup\n",
      "image/setup": { script: "#!/bin/sh\n" }
    })
    expect(refusal(kitPack(dir, docker), "image.setup", docker.calls())).toEqual(REFUSED)
  })

  it("refuses a module that is a link out of the pack", () => {
    const docker = fakeDocker()
    const elsewhere = tree({ "deployment.ts": "export {}\n" })
    const dir = checkout("main", {
      "pack.toml": manifest(`[modules]\ndeployment = "./deployment.ts"`),
      "deployment.ts": { link: path.join(elsewhere, "deployment.ts") }
    })
    expect(refusal(kitPack(dir, docker), "modules.deployment", docker.calls())).toEqual(REFUSED)
  })

  it("refuses a module inside a repository nested in the pack, whose files its checkout does not hold", () => {
    const docker = fakeDocker()
    const nested = { "nested/deployment.ts": "export {}\n" }
    const dir = tree({ "pack.toml": manifest(`[modules]\ndeployment = "./nested/deployment.ts"`), ...nested })
    git(path.join(dir, "nested"), "init", "-q", "-b", "main")
    git(path.join(dir, "nested"), "add", "-A")
    git(path.join(dir, "nested"), "commit", "-q", "-m", "nested")
    git(dir, "init", "-q", "-b", "main")
    git(dir, "add", "-A")
    git(dir, "commit", "-q", "-m", "pack")
    expect(refusal(kitPack(dir, docker), "modules.deployment", docker.calls())).toEqual(REFUSED)
  })

  it("refuses a module that is a relative link out of the pack, naming where it leads", () => {
    const docker = fakeDocker()
    const parent = tree({
      "outside/deployment.ts": "export {}\n",
      "pack/pack.toml": manifest(`[modules]\ndeployment = "./deployment.ts"`),
      "pack/deployment.ts": { link: "../outside/deployment.ts" }
    })
    const dir = path.join(parent, "pack")
    git(dir, "init", "-q", "-b", "main")
    git(dir, "add", "-A")
    git(dir, "commit", "-q", "-m", "pack")
    const out = kitPack(dir, docker)
    expect({
      ...refusal(out, "modules.deployment", docker.calls()),
      leads: out.stderr.includes(`leads out of the pack, to ${fs.realpathSync(path.join(parent, "outside/deployment.ts"))}`),
      ignored: out.stderr.includes("ignored file")
    }, out.stderr).toEqual({ ...REFUSED, leads: true, ignored: false })
  })

  it("refuses a link to nothing among the binaries", () => {
    const docker = fakeDocker()
    const dir = tree({ "pack.toml": manifest(`[image]\nbinaries = "./bin"`), "bin/tool": { link: "/nonexistent/tool" } })
    expect(refusal(kitPack(dir, docker), "image.binaries", docker.calls())).toEqual(REFUSED)
  })

  it("refuses a link to nothing inside a directory the binaries link to, naming it", () => {
    const docker = fakeDocker()
    const linked = tree({ "tool": { link: "/nonexistent/tool" } })
    const dir = tree({ "pack.toml": manifest(`[image]\nbinaries = "./bin"`), "bin/lib": { link: linked } })
    const out = kitPack(dir, docker)
    expect({ ...refusal(out, "image.binaries", docker.calls()), named: out.stderr.includes("bin/lib/tool") }, out.stderr)
      .toEqual({ ...REFUSED, named: true })
  })

  it("prints its usage, not a shell error, for an option with no value", () => {
    const docker = fakeDocker()
    const out = kit(docker, "pack", tree({ "pack.toml": manifest() }), "--tag")
    expect({ status: out.status, usage: out.stderr.includes("kit pack <dir>"), unbound: out.stderr.includes("unbound") })
      .toEqual({ status: 2, usage: true, unbound: false })
  })
})

describe("kit pack builds", () => {
  /** A checkout on branch `it's-x` holding the sample pack with binaries, then an untracked and an ignored file beside. */
  const built = () => {
    const docker = fakeDocker()
    const elsewhere = tree({ "tool": { script: "#!/bin/sh\necho tool\n" } })
    const dir = checkout("it's-x", {
      "pack.toml": manifest(`[image]\nbinaries = "./build"`),
      ".gitignore": "build/\nignored.txt\n",
      "tracked.txt": "tracked\n"
    })
    lay(dir, {
      "untracked.txt": "untracked\n",
      "ignored.txt": "ignored\n",
      "build/own": { script: "#!/bin/sh\necho own\n" },
      "build/tool": { link: path.join(elsewhere, "tool") }
    })
    const out = kitPack(dir, docker)
    return { docker, dir, out, context: docker.context }
  }

  it("builds the pack's image, tagged <name>-rig:<tag>, from the base image named", () => {
    const { docker, out } = built()
    const builds = docker.calls().filter((call) => call.startsWith("build "))
    expect({ status: out.status, builds: builds.length }).toEqual({ status: 0, builds: 1 })
    expect(builds[0]).toContain("--build-arg BASE=siprig:b1")
    expect(builds[0]).toContain("-t sample-rig:t1")
  })

  it("stages the pack's tree as its checkout holds it: tracked and untracked files, no ignored one", () => {
    const { context } = built()
    expect(filesUnder(path.join(context, "pack"))).toEqual([".gitignore", "pack.toml", "tracked.txt", "untracked.txt"])
  })

  it("stages the binaries as files, a link followed to the file it names", () => {
    const { context } = built()
    const binaries = path.join(context, "binaries")
    const tool = fs.lstatSync(path.join(binaries, "tool"))
    expect({
      files: filesUnder(binaries),
      toolIsFile: tool.isFile(),
      toolRuns: (tool.mode & 0o111) !== 0,
      tool: fs.readFileSync(path.join(binaries, "tool"), "utf8")
    }).toEqual({ files: ["own", "tool"], toolIsFile: true, toolRuns: true, tool: "#!/bin/sh\necho tool\n" })
  })

  it("writes the wrapper naming the pack's wrapper and the image's tag", () => {
    const { context } = built()
    const wrapper = fs.readFileSync(path.join(context, "wrapper"), "utf8")
    expect({
      name: wrapper.includes("\nNAME=sample\n"),
      image: wrapper.includes(`IMAGE="\${SIPRIG_IMAGE:-sample-rig:t1}"`),
      placeholders: /@(WRAPPER|IMAGE)@/.test(wrapper)
    }).toEqual({ name: true, image: true, placeholders: false })
  })

  it("stamps the pack's provenance off its checkout, its branch byte for byte", () => {
    const { context, dir } = built()
    const stamp = fs.readFileSync(path.join(context, "stamp", "sample.env"), "utf8").split("\n")
    expect(stamp).toContain(`SHA=${git(dir, "rev-parse", "HEAD").trim()}`)
    expect(stamp).toContain("BRANCH=it's-x")
    expect(stamp).toContain("DIR=/opt/siprig/pack")
  })

  it("labels the pack's image with its checkout's commit, dirty flag and diff digest, those of its stamp", () => {
    const { context, docker, dir } = built()
    const stamp = fs.readFileSync(path.join(context, "stamp", "sample.env"), "utf8")
    const diff = /^DIFF=([0-9a-f]{64})$/m.exec(stamp)?.[1]
    const build = docker.calls().find((call) => call.startsWith("build ")) ?? ""
    expect({
      commit: build.includes(`--label org.siprig.pack.commit=${git(dir, "rev-parse", "HEAD").trim()} `),
      dirty: build.includes("--label org.siprig.pack.dirty=1 "),
      diff: diff !== undefined && build.includes(`--label org.siprig.pack.diff=${diff} `)
    }).toEqual({ commit: true, dirty: true, diff: true })
  })
})

describe("kit stamp", () => {
  it("prints the commit, dirty flag and diff digest of the checkout holding the directory, as the pack's labels state them", () => {
    const docker = fakeDocker()
    const dir = checkout("main", { "pack.toml": manifest(), "tracked.txt": "tracked\n" })
    const clean = kit(docker, "stamp", dir)
    fs.writeFileSync(path.join(dir, "tracked.txt"), "changed\n")
    const dirty = kit(docker, "stamp", dir)
    kitPack(dir, docker)
    const build = docker.calls().find((call) => call.startsWith("build ")) ?? ""
    const labels = build.match(/org\.siprig\.pack\.(commit|dirty|diff)=\S*/g)
    const digest = /^DIFF=([0-9a-f]{64})$/m.exec(dirty.stdout)?.[1] ?? "none"
    const sha = git(dir, "rev-parse", "HEAD").trim()
    expect({ clean: clean.stdout, dirty: dirty.stdout, labels }).toEqual({
      clean: `SHA=${sha}\nDIRTY=0\nDIFF=\n`,
      dirty: `SHA=${sha}\nDIRTY=1\nDIFF=${digest}\n`,
      labels: [`org.siprig.pack.commit=${sha}`, "org.siprig.pack.dirty=1", `org.siprig.pack.diff=${digest}`]
    })
  })

  /** The DIFF line `kit stamp` prints for `dir` after `change`. */
  const diffAfter = (dir: string, change: () => void): string => {
    change()
    const out = kit(fakeDocker(), "stamp", dir)
    expect(out.status, out.stderr).toBe(0)
    return /^DIFF=(.*)$/m.exec(out.stdout)?.[1] ?? ""
  }

  it("tells two contents of an untracked file outside the directory named apart: the stamp is the checkout's", () => {
    const top = checkout("main", { "pack/pack.toml": manifest(), "crates/core/src/lib.rs": "mod extra;\n" })
    const pack = path.join(top, "pack")
    const extra = path.join(top, "crates/core/src/extra.rs")
    const one = diffAfter(pack, () => fs.writeFileSync(extra, "pub const SAID: &str = \"one\";\n"))
    const two = diffAfter(pack, () => fs.writeFileSync(extra, "pub const SAID: &str = \"two\";\n"))
    expect({ one: one.length, differ: one !== two }).toEqual({ one: 64, differ: true })
  })

  it("tells two contents of a tracked binary file apart", () => {
    const top = checkout("main", { "pack.toml": manifest(), "blob.bin": "\u0000\u0001base" })
    const blob = path.join(top, "blob.bin")
    const one = diffAfter(top, () => fs.writeFileSync(blob, "\u0000\u0001one"))
    const two = diffAfter(top, () => fs.writeFileSync(blob, "\u0000\u0001two"))
    expect({ one: one.length, differ: one !== two }).toEqual({ one: 64, differ: true })
  })

  it("reads an untracked link by its text, a link to a directory included, and tells two targets apart", () => {
    const top = checkout("main", { "pack.toml": manifest(), "a/file": "a\n", "b/file": "b\n" })
    const modules = path.join(top, "modules")
    const one = diffAfter(top, () => fs.symlinkSync("a", modules))
    const two = diffAfter(top, () => {
      fs.rmSync(modules)
      fs.symlinkSync("b", modules)
    })
    expect({ one: one.length, differ: one !== two }).toEqual({ one: 64, differ: true })
  })

  it("walks a nested repository's files as plain files, tells two contents of one apart, and leaves out what the checkout ignores", () => {
    const top = checkout("main", { "pack.toml": manifest(), ".gitignore": "target/\n" })
    lay(top, { "nested/src/lib.rs": "one\n" })
    git(path.join(top, "nested"), "init", "-q", "-b", "main")
    const lib = path.join(top, "nested/src/lib.rs")
    const one = diffAfter(top, () => {})
    const built = diffAfter(top, () => lay(top, { "nested/target/out": "built\n" }))
    const two = diffAfter(top, () => fs.writeFileSync(lib, "two\n"))
    expect({ one: one.length, ignored: built === one, differ: one !== two }).toEqual({ one: 64, ignored: true, differ: true })
  })

  it("counts an untracked file where the checkout's own setting hides untracked files from its status", () => {
    const top = checkout("main", { "pack.toml": manifest() })
    git(top, "config", "status.showUntrackedFiles", "no")
    const added = path.join(top, "added.rs")
    fs.writeFileSync(added, "one\n")
    const one = kit(fakeDocker(), "stamp", top).stdout
    const two = diffAfter(top, () => fs.writeFileSync(added, "two\n"))
    expect({ dirty: one.includes("DIRTY=1\n"), differ: !one.includes(`DIFF=${two}\n`) }).toEqual({ dirty: true, differ: true })
  })

  it("tells an untracked file's executable bit apart", () => {
    const top = checkout("main", { "pack.toml": manifest() })
    const verb = path.join(top, "verb")
    const plain = diffAfter(top, () => fs.writeFileSync(verb, "#!/bin/sh\n", { mode: 0o644 }))
    const runs = diffAfter(top, () => fs.chmodSync(verb, 0o755))
    expect({ plain: plain.length, differ: plain !== runs }).toEqual({ plain: 64, differ: true })
  })

  it("prints the branch too with --full, the form --stamp takes", () => {
    const top = checkout("it's-x", { "pack.toml": manifest() })
    const out = kit(fakeDocker(), "stamp", top, "--full")
    const sha = git(top, "rev-parse", "HEAD").trim()
    expect({ status: out.status, stdout: out.stdout }).toEqual({ status: 0, stdout: `SHA=${sha}\nBRANCH=it's-x\nDIRTY=0\nDIFF=\n` })
  })

  it("refuses a directory in no checkout, exit 2", () => {
    const out = kit(fakeDocker(), "stamp", tree())
    expect({ status: out.status, said: out.stderr.includes("in no git checkout") }).toEqual({ status: 2, said: true })
  })
})

describe("kit pack --stamp", () => {
  /** A stamp as `kit stamp --full` prints it, of another commit than the checkout's, dirty. */
  const HANDED = `SHA=${"a".repeat(40)}\nBRANCH=before\nDIRTY=1\nDIFF=${"d".repeat(64)}\n`

  /** `kit pack` of a sample checkout, then changed, given the stamp file holding `stamp`. */
  const packed = (stamp: string) => {
    const docker = fakeDocker()
    const dir = checkout("main", { "pack.toml": manifest(), "tracked.txt": "tracked\n" })
    fs.writeFileSync(path.join(dir, "tracked.txt"), "changed since the stamp\n")
    const file = path.join(tree(), "stamp.env")
    fs.writeFileSync(file, stamp)
    const out = kit(docker, "pack", dir, "--tag", "t1", "--base", "siprig:b1", "--stamp", file)
    return { out, docker }
  }

  it("labels the image and writes its stamp from the stamp handed, not from the checkout as it stands", () => {
    const { out, docker } = packed(HANDED)
    const build = docker.calls().find((call) => call.startsWith("build ")) ?? ""
    const stamp = fs.readFileSync(path.join(docker.context, "stamp", "sample.env"), "utf8")
    expect({ status: out.status, labels: build.match(/org\.siprig\.pack\.(commit|dirty|diff)=\S*/g), stamp }).toEqual({
      status: 0,
      labels: [`org.siprig.pack.commit=${"a".repeat(40)}`, "org.siprig.pack.dirty=1", `org.siprig.pack.diff=${"d".repeat(64)}`],
      stamp: `${HANDED}DIR=/opt/siprig/pack\n`
    })
  })

  for (const [named, stamp, says] of [
    ["lacks the branch", `SHA=${"a".repeat(40)}\nDIRTY=0\nDIFF=\n`, "no BRANCH"],
    ["states a dirty tree with no digest", `SHA=${"a".repeat(40)}\nBRANCH=b\nDIRTY=1\nDIFF=\n`, "DIRTY=1"],
    ["states a key of no stamp", `SHA=${"a".repeat(40)}\nBRANCH=b\nDIRTY=0\nDIFF=\nDIR=/x\n`, "DIR is no key"]
  ] as const) {
    it(`refuses, exit 2, before docker is called, a stamp that ${named}`, () => {
      const { out, docker } = packed(stamp)
      expect({ status: out.status, said: out.stderr.includes(says), calls: docker.calls().filter((call) => call.startsWith("build ")) })
        .toEqual({ status: 2, said: true, calls: [] })
    })
  }
})
