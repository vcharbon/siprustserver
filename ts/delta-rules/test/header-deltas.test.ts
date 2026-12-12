/**
 * A system's header-delta file: the loader's refusals, each naming its entry,
 * a file standing beside the shipped ones, and the declaration a header probe
 * matches, the initial INVITE apart and the protected messages carved out.
 */
import { NodeFileSystem } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { declarationOf, type HeaderPolicy, loadHeaderDeltas } from "../src/header-deltas.js"
import { headerProbe } from "./probes.js"

const POLICY: HeaderPolicy = {
  knows: (header) => ["allow", "x-route-tag", "warning", "via"].includes(header),
  stackManages: (header) => header === "via",
  protected: [
    { header: "allow", breach: "left-off", status: 405, rfc: "RFC 3261 §8.2.1" },
    { header: "allow", breach: "stated", request: "ACK", rfc: "RFC 3261 §20 Table 2" }
  ]
}

const run = <A, E>(effect: Effect.Effect<A, E, FileSystem.FileSystem>): Promise<A> =>
  Effect.runPromise(Effect.provide(effect, NodeFileSystem.layer))

const tempFiles = (files: Record<string, unknown>, suffix = ".json"): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "header-deltas-"))
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, `${name}${suffix}`), typeof body === "string" ? body : JSON.stringify(body))
  }
  return dir
}

const declaration = (over: Record<string, unknown> = {}) => ({
  header: "X-Route-Tag",
  message: { status: "4xx", method: "INVITE" },
  delta: "lost",
  reason: "the system rebuilds its failure finals",
  ...over
})

const fileOf = (...declarations: ReadonlyArray<unknown>) => ({ sut: "solo", declarations })

const load = (dir: string, beside?: string) => loadHeaderDeltas("solo", { dir, beside, policy: POLICY })

/** What a refused load says: the corruption's entry and reason, or the other error's own tag. */
const refusal = async (body: unknown): Promise<string> => {
  const error = await run(Effect.flip(load(tempFiles({ solo: body }))))
  return error._tag === "DeltaRules.HeaderDeltasCorrupt" ? `${error.entry}: ${error.reason}` : error._tag
}

describe("the loader refusals", () => {
  it("a system with no file is missing, not corrupt", async () => {
    expect(await run(Effect.flip(load(tempFiles({}))).pipe(Effect.map((e) => e._tag)))).toBe("DeltaRules.HeaderDeltasMissing")
  })

  it("a file that is not JSON, or not the schema, refuses", async () => {
    expect(await refusal("{ nope")).toMatch(/^-1: not JSON/)
    expect(await refusal(fileOf(declaration({ wildcard: true })))).toMatch(/^-1: /)
    expect(await refusal(fileOf(declaration({ message: { status: "4xx", method: "*" } })))).toMatch(/^-1: /)
    expect(await refusal(fileOf(declaration({ delta: "dropped" })))).toMatch(/^-1: /)
    expect(await refusal(fileOf(declaration({ reason: "" })))).toMatch(/^-1: /)
  })

  it("a file declaring another system refuses", async () => {
    expect(await refusal({ sut: "other", declarations: [] })).toMatch(/declares other, not solo/)
  })

  it("a header the deployment does not know refuses, naming the entry", async () => {
    expect(await refusal(fileOf(declaration(), declaration({ header: "X-Unheard-Of" }))))
      .toEqual("1: header x-unheard-of is no header this deployment knows")
  })

  it("a header the stack manages refuses", async () => {
    expect(await refusal(fileOf(declaration({ header: "v" })))).toMatch(/^0: header via is managed by the stack/)
  })

  it("an INVITE declaration states initial, and no other method does", async () => {
    expect(await refusal(fileOf(declaration({ message: { request: "INVITE" } })))).toMatch(/^0: a declaration on an INVITE states `initial`/)
    expect(await refusal(fileOf(declaration({ message: { request: "BYE", initial: false } })))).toMatch(/^0: `initial` is stated on an INVITE alone/)
  })

  it("a delta an RFC MUST forbids on the whole message refuses", async () => {
    expect(await refusal(fileOf(declaration({ header: "Allow", message: { request: "ACK" }, delta: "relayed-onward" }))))
      .toEqual("0: a relayed-onward allow on ACK breaks RFC 3261 §20 Table 2")
  })

  it("one header, message and delta declared twice refuses", async () => {
    expect(await refusal(fileOf(declaration(), declaration({ header: "x-route-tag", reason: "again" }))))
      .toEqual("1: declared twice: x-route-tag|4xx to INVITE|lost")
  })

  it("a file beside the shipped ones stands in for it", async () => {
    const shipped = tempFiles({ solo: fileOf() })
    const beside = tempFiles({ solo: fileOf(declaration()) }, ".header-deltas.json")
    const loaded = await run(load(shipped, beside))
    expect([...loaded.byKey.keys()]).toEqual(["x-route-tag|4xx to INVITE|lost"])
  })
})

describe("the declaration a header probe matches", () => {
  const loaded = (...declarations: ReadonlyArray<unknown>) => run(load(tempFiles({ solo: fileOf(...declarations) })))
  const lostOn = (name: string, scope: Parameters<typeof headerProbe>[0]["scope"]) =>
    headerProbe({ name, scope, captured: ["a1"], inbound: true })

  it("matches the header by its canonical name, the message by its status class, the delta by the row", async () => {
    const deltas = await loaded(declaration())
    expect(declarationOf(deltas, lostOn("x-route-tag", { kind: "response", status: 486, cseqMethod: "INVITE" }))?.reason)
      .toEqual("the system rebuilds its failure finals")
    expect(declarationOf(deltas, lostOn("X-Route-Tag", { kind: "response", status: 180, cseqMethod: "INVITE" }))).toBeUndefined()
    const moved = headerProbe({ name: "X-Route-Tag", scope: { kind: "response", status: 486, cseqMethod: "INVITE" }, captured: ["a1"] })
    expect(declarationOf(deltas, moved)).toBeUndefined()
  })

  it("the initial INVITE does not cover a CANCEL, nor a re-INVITE, and the reverse", async () => {
    const initial = await loaded(declaration({ message: { request: "INVITE", initial: true } }))
    expect(declarationOf(initial, lostOn("X-Route-Tag", { kind: "initial-invite" }))).toBeDefined()
    expect(declarationOf(initial, lostOn("X-Route-Tag", { kind: "request", method: "CANCEL", inDialog: false }))).toBeUndefined()
    expect(declarationOf(initial, lostOn("X-Route-Tag", { kind: "request", method: "INVITE", inDialog: true }))).toBeUndefined()
    const cancel = await loaded(declaration({ message: { request: "CANCEL" } }))
    expect(declarationOf(cancel, lostOn("X-Route-Tag", { kind: "initial-invite" }))).toBeUndefined()
    expect(declarationOf(cancel, lostOn("X-Route-Tag", { kind: "request", method: "CANCEL", inDialog: false }))).toBeDefined()
  })

  it("carves the message an RFC MUST protects out of a status class", async () => {
    const deltas = await loaded(declaration({ header: "Allow" }))
    expect(declarationOf(deltas, lostOn("Allow", { kind: "response", status: 403, cseqMethod: "INVITE" }))).toBeDefined()
    expect(declarationOf(deltas, lostOn("Allow", { kind: "response", status: 405, cseqMethod: "INVITE" }))).toBeUndefined()
  })
})
