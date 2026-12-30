/**
 * What the site answers for the parts a deployment does not compose: no triage
 * entry is a field left out, no tools or no roots a refusal that names them.
 */
import { Tools } from "@sip/corpus"
import { Effect } from "effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import type { ViewerConfig } from "../src/config.ts"
import { values } from "./fixture-pack.ts"
import { get } from "./server.ts"

describe("a deployment that composes less", () => {
  it("states no triage field in the config where it has no triage entry", async () => {
    const stated = await get(values(), {}, "/api/config")
    expect(stated.json).toMatchObject({ triage: { lane: "sim" } })
    const none = await get({ ...values(), triage: undefined }, {}, "/api/config")
    expect(none.status).toBe(200)
    expect(none.json).not.toHaveProperty("triage")
  })

  it("is refused its source list by the tools it does not compose", async () => {
    const answer = await get(values(), { tools: Tools.layer }, "/api/sources")
    expect(answer.status).toBe(409)
    expect(answer.json).toMatchObject({ reason: expect.stringContaining("no tools are composed") })
  })

  it("is refused its workspace's pcaps by the same lack", async () => {
    const pcaps = fs.mkdtempSync(path.join(os.tmpdir(), "site-pcaps-"))
    try {
      fs.writeFileSync(path.join(pcaps, "one.pcap"), "")
      const config = path.join(pcaps, "rig.toml")
      fs.writeFileSync(config, "")
      const workspace = { pcaps, inbox: path.join(pcaps, "inbox"), config } as ViewerConfig.Values["workspace"]
      const answer = await get({ ...values(), workspace }, { tools: Tools.layer }, "/api/pcaps")
      expect(answer.status, answer.body).toBe(409)
      expect(answer.json).toMatchObject({ reason: expect.stringContaining("no tools are composed") })
    } finally {
      fs.rmSync(pcaps, { recursive: true, force: true })
    }
  })

  it("lists its sources where it composes them", async () => {
    const rows = { rows: [], total: 0 }
    const answer = await get(values(), { sources: { list: () => Effect.succeed(rows) } }, "/api/sources")
    expect(answer.status).toBe(200)
    expect(answer.json).toMatchObject({ ...rows, roots: ["/nowhere/corpus/_uploads", "/nowhere/pcaps"] })
  })
})
