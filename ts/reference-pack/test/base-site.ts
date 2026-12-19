/**
 * The base's site as a test drives it: `site-main.ts` started over a run of
 * the base (`base-route.ts` `Placed`), its triage roots the workspace's, on a
 * free address, its log and config under `work`; answering once `GET
 * /api/lanes` does, refused with its log where it exits first. The site's
 * environment is the base run's, so a job it starts inherits it.
 */
import type { ChildProcess } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { type Placed, started, until } from "./base-route.ts"
import { freeAddresses } from "./hosted-workspace.ts"

/** A started site: its origin, and its stop, which resolves once it exited. */
export interface Site {
  readonly origin: string
  readonly stop: () => Promise<void>
}

/** The base's site over `placed`, its files under `work`, `extra` over its environment, once it answers. */
export const siteOn = async (placed: Placed, work: string, extra: NodeJS.ProcessEnv = {}): Promise<Site> => {
  const config = path.join(work, "site.config.json")
  const log = path.join(work, "site.log")
  fs.writeFileSync(config, JSON.stringify({
    caseRoots: [],
    triage: {
      registry: path.join(placed.workspace, "state", "registry.json"),
      repoRoot: placed.workspace,
      corpus: path.join(placed.workspace, "artifacts"),
      sessions: path.join(placed.workspace, "runs")
    }
  }))
  const [address] = await freeAddresses(["tcp"])
  const origin = `http://${address}`
  const site: ChildProcess = started(placed, "site-main.ts", log, {
    ...extra,
    SIPRIG_SITE_CONFIG: config,
    SIPRIG_SITE_PORT: address!.split(":")[1]!
  })
  let ended: string | undefined
  site.once("exit", (code, signal) => {
    ended = `exited with code ${code} (signal ${signal})`
  })
  await until(async () => {
    if (ended !== undefined) throw new Error(`the site ${ended}: ${fs.readFileSync(log, "utf8")}`)
    return fetch(`${origin}/api/lanes`).then((answer) => answer.ok, () => false)
  })
  const stop = async () => {
    if (ended !== undefined) return
    const exited = new Promise((resolve) => site.once("exit", resolve))
    site.kill("SIGTERM")
    await exited
  }
  return { origin, stop }
}
