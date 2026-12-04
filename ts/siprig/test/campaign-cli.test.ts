/**
 * `siprig-campaign run --audio`: a level other than none, failing or all
 * refuses the line, exit 2, naming the word, before any pack, store or lane
 * is read; a level it reads goes on to the run, here refused for the pack
 * the environment names none of.
 */
import { spawnSync } from "node:child_process"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const TSX = path.join(PACKAGE, "node_modules/.bin/tsx")

/**
 * `siprig-campaign run <flags…>` with no pack and no workspace in the
 * environment: its exit status and its stderr line of the verb's own, among
 * the runtime's warnings.
 */
const run = (...flags: ReadonlyArray<string>) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const name of ["SIPRIG_PACK", "SIPRIG_WORKSPACE"]) delete env[name]
  const out = spawnSync(TSX, [path.join(PACKAGE, "src/campaign-cli.ts"), "run", ...flags], {
    cwd: PACKAGE,
    encoding: "utf8",
    env
  })
  return { status: out.status, said: out.stderr.split("\n").find((line) => line.startsWith("siprig-campaign run:")) }
}

describe("siprig-campaign run --audio", () => {
  it("refuses a level it does not read, naming it", () => {
    expect(run("--audio", "loud")).toEqual({
      status: 2,
      said: "siprig-campaign run: --audio loud: the level is none, failing or all"
    })
  })

  it("takes each level it reads on to the run", () => {
    for (const level of ["none", "failing", "all"]) {
      expect(run("--audio", level), level).toEqual({ status: 2, said: "siprig-campaign run: SIPRIG_PACK names no pack" })
    }
  })
})
