/**
 * The kit's wrapper over a workspace that is a part of a git repository: what `up` mounts for git,
 * and what it says where it mounts nothing; and the verbs its `--help` ends with, which the image
 * lists for itself (`siprig-in verbs`).
 */
import { execFileSync, spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterEach, beforeEach, expect, it } from "vitest"
import { checkout, type Docker, fakeDocker, git, KIT_DIR, lay, tree } from "./kit-harness.ts"

let docker: Docker
let wrapper: string
let made: Array<string>
beforeEach(() => {
  docker = fakeDocker()
  wrapper = path.join(docker.bin, "sample")
  fs.writeFileSync(wrapper, execFileSync(path.join(KIT_DIR, "render-wrapper"), ["sample", "sample-rig:t1"]), { mode: 0o755 })
  made = [docker.bin]
})
afterEach(() => {
  for (const dir of made) fs.rmSync(dir, { recursive: true, force: true })
})

const kept = (dir: string): string => {
  made.push(dir)
  return fs.realpathSync(dir)
}

/** The wrapper over `workspace`; its exit status, and its lines on both outputs. */
const sample = (workspace: string, ...args: ReadonlyArray<string>) => {
  const env: NodeJS.ProcessEnv = { ...process.env, LC_ALL: "C", PATH: `${docker.bin}:${process.env["PATH"] ?? ""}` }
  for (const name of ["SIPRIG_IMAGE", "SIPRIG_NETWORK", "SIPRIG_ENV_FILE", "SIPRIG_WORKSPACE"]) delete env[name]
  const out = spawnSync(wrapper, ["-w", workspace, ...args], { encoding: "utf8", env })
  return { status: out.status, text: `${out.stdout}${out.stderr}` }
}

/** A repository holding a workspace in `sip-tests/`: the repository, the workspace. */
const project = (): readonly [string, string] => {
  const top = kept(checkout("main", { "src/app.c": "", "sip-tests/rig.toml": "" }))
  return [top, path.join(top, "sip-tests")]
}

/** `sample --help`: its exit status, and what it prints after its own text. */
const verbsHelped = () => {
  const out = spawnSync(wrapper, ["--help"], { encoding: "utf8", env: { ...process.env, SIPRIG_IMAGE: "", PATH: `${docker.bin}:${process.env["PATH"] ?? ""}` } })
  expect(out.stdout, out.stderr).toContain("sample init [--mcp] <dir>")
  return { status: out.status, verbs: out.stdout.slice(out.stdout.lastIndexOf("\n\n") + 2) }
}

const LISTED = "The pack's verbs:\n  campaign <flags>…  a run\n  silent\n"

const NOT_MOUNTED = "an agent cannot commit"

it("mounts the workspace alone and says what then cannot be done, until a new up is asked for the repository", () => {
  const [top, workspace] = project()
  const alone = sample(workspace, "up")
  expect(alone.status, alone.text).toBe(0)
  expect(alone.text).toContain(NOT_MOUNTED)
  expect(alone.text).toContain(`\`sample up --repository\` mounts ${top}`)
  expect(docker.mounted()).toEqual([workspace])

  const running = sample(workspace, "up", "--repository")
  expect(running.status).toBe(1)
  expect(running.text).toContain("already runs without the repository: `sample down` first")

  expect(sample(workspace, "down").status).toBe(0)
  const whole = sample(workspace, "up", "--repository")
  expect(whole.status, whole.text).toBe(0)
  expect(whole.text).toContain(`mounted ${top} too`)
  expect(whole.text).not.toContain(NOT_MOUNTED)
  expect(docker.mounted()).toEqual([top])
  expect(sample(workspace, "up").text).not.toContain(NOT_MOUNTED)
})

it("mounts the git directory of a worktree and of a submodule, which lies outside their top", () => {
  const [top] = project()
  const worktree = path.join(kept(tree()), "worktree")
  git(top, "worktree", "add", "-q", worktree)
  const inWorktree = path.join(worktree, "sip-tests")
  expect(sample(inWorktree, "up", "--repository").status).toBe(0)
  expect([...docker.mounted()].sort()).toEqual([path.join(top, ".git"), worktree].sort())
  sample(inWorktree, "down")

  const outer = kept(checkout("main", { "README.md": "" }))
  git(outer, "-c", "protocol.file.allow=always", "submodule", "add", "-q", top, "parts/app")
  const submodule = path.join(outer, "parts/app")
  lay(submodule, { "rig.toml": "" })
  expect(sample(submodule, "up", "--repository").status).toBe(0)
  expect([...docker.mounted()].sort()).toEqual([path.join(outer, ".git/modules/parts/app"), submodule])
})

it("has nothing to say of a workspace that is the top of its repository, or in none", () => {
  const top = kept(checkout("main", { "rig.toml": "" }))
  expect(sample(top, "up").text).not.toContain(NOT_MOUNTED)
  sample(top, "down")
  expect(sample(top, "up", "--repository").status).toBe(0)
  expect(docker.mounted()).toEqual([top])
  sample(top, "down")

  const none = kept(tree({ "rig.toml": "" }))
  expect(sample(none, "up").text).not.toContain(NOT_MOUNTED)
  sample(none, "down")
  const refused = sample(none, "up", "--repository")
  expect(refused.status).toBe(1)
  expect(refused.text).toMatch(/no repository that holds .*not a git repository.*`git init`/)
})

it("asks for the real path of a workspace named through a link, which git needs", () => {
  const [, workspace] = project()
  const link = path.join(docker.bin, "link")
  fs.symlinkSync(workspace, link)
  const refused = sample(link, "up", "--repository")
  expect(refused.status).toBe(1)
  expect(refused.text).toContain(`\`sample -w ${workspace} up --repository\``)
})

it("ends --help with the verbs its image lists, or why it lists none, and exits 0", () => {
  expect(verbsHelped()).toEqual({ status: 0, verbs: "sample-rig:t1 does not list its verbs.\n" })
  docker.lists(LISTED)
  expect(verbsHelped()).toEqual({ status: 0, verbs: LISTED })
  docker.unloaded()
  expect(verbsHelped()).toEqual({ status: 0, verbs: "The verbs of sample-rig:t1 are listed here once it is loaded.\n" })
})

it("refuses a line its help does not know with exit 2, naming what it does not know", () => {
  const [, workspace] = project()
  for (const [line, named] of [
    ["--bogus up", "--bogus"],
    ["up --bogus", "--bogus"],
    ["init --bogus", "--bogus"],
    ["down --force --bogus", "--bogus"],
    ["restart --bogus", "--bogus"],
    ["status --bogus", "--bogus"],
    ["logs bogus", "bogus"],
    ["upgrade-pg --bogus", "--bogus"],
    ["load", "image tarball"]
  ] as const) {
    const refused = sample(workspace, ...line.split(" "))
    expect(refused.status, line).toBe(2)
    expect(refused.text, line).toContain(named)
  }
})

it("refuses a verb its image does not list with exit 2, and one it lists, or may have, for want of a container with 1", () => {
  const [, workspace] = project()
  expect(sample(workspace, "bogus")).toMatchObject({ status: 1, text: expect.stringContaining("is not running") })
  docker.lists(LISTED)
  expect(sample(workspace, "bogus")).toMatchObject({ status: 2, text: expect.stringContaining("bogus is no verb of sample-rig:t1") })
  expect(sample(workspace, "silent")).toMatchObject({ status: 1, text: expect.stringContaining("is not running") })
})

it("lists the pack's verbs by the forms their commands state, and the base's that none of them replaces", () => {
  const base = path.join(KIT_DIR, "image/bin")
  const pack = kept(tree({
    "siprig-campaign": { script: "#!/bin/sh\n# A campaign.\n#\n#   campaign <flags>…  a run\n#   campaign check     no call\nset -eu\n#   campaign late\n" },
    "siprig-busy": { script: "#!/bin/sh\n" },
    "siprig-silent": { script: "#!/bin/sh\nexit 0\n" }
  }))
  const listed = spawnSync(path.join(base, "siprig-in"), ["verbs"], { encoding: "utf8", env: { ...process.env, PATH: `${pack}:${base}:${process.env["PATH"] ?? ""}` } })
  expect(listed.status, listed.stderr).toBe(0)
  const [ours, theirs] = listed.stdout.split("The base image's verbs:\n")
  expect(ours).toBe("The pack's verbs:\n  campaign <flags>…  a run\n  campaign check     no call\n  silent\n")
  expect(theirs).toMatch(/^ {2}replay --lane <lane> /m)
  expect(theirs).not.toMatch(/^ {2}(campaign|in|site|store|workspace|busy)\b/m)
})

it("neither lists nor runs a base verb the pack states it does not offer, and says why", () => {
  const base = path.join(KIT_DIR, "image/bin")
  const pack = kept(tree({ "image/not-offered": "fuzz its lanes place no drawn calls\n" }))
  const asked = (...args: ReadonlyArray<string>) =>
    spawnSync(path.join(base, "siprig-in"), args, {
      encoding: "utf8",
      env: { ...process.env, SIPRIG_PACK: pack, PATH: `${base}:${process.env["PATH"] ?? ""}` }
    })
  const listed = asked("verbs")
  expect(listed.status, listed.stderr).toBe(0)
  expect(listed.stdout).toMatch(/^ {2}replay --lane <lane> /m)
  expect(listed.stdout).not.toMatch(/^ {2}fuzz\b/m)
  expect(asked("verb", "fuzz")).toMatchObject({
    status: 2,
    stderr: "siprig-in: fuzz is not offered by this image: its lanes place no drawn calls\n"
  })
})
