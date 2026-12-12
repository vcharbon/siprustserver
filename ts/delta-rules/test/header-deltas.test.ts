/**
 * A system's header-delta file: the loader's refusals, each naming its entry,
 * a file standing beside the shipped ones, the declaration a header probe
 * matches over its lists and wildcards, the initial INVITE apart and the
 * protected messages carved out, and the row keys a declaration covers.
 */
import { NodeFileSystem } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { coversKey, declarationOf, declarationText, type HeaderPolicy, loadHeaderDeltas } from "../src/header-deltas.js"
import { headerProbe } from "./probes.js"

const POLICY: HeaderPolicy = {
  knows: (header) => ["allow", "x-route-tag", "warning", "via"].includes(header),
  stackManaged: new Set(["via"]),
  protected: [
    { header: "allow", delta: "lost", status: 405, rfc: "RFC 3261 §8.2.1" },
    { header: "allow", delta: "relayed-onward", request: "ACK", rfc: "RFC 3261 §20 Table 2" }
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

  it("a declaration naming INVITE states initial, and one naming neither INVITE nor any does not", async () => {
    expect(await refusal(fileOf(declaration({ message: { request: ["BYE", "INVITE"] } })))).toMatch(/^0: a declaration naming INVITE states `initial`/)
    expect(await refusal(fileOf(declaration({ message: { request: ["BYE", "ACK"], initial: false } }))))
      .toMatch(/^0: `initial` is stated where INVITE or "any" is named, not on BYE, ACK/)
  })

  it("a delta an RFC MUST forbids on a whole message named refuses, in a list too", async () => {
    expect(await refusal(fileOf(declaration({ header: ["Warning", "Allow"], message: { request: ["BYE", "ACK"] }, delta: "relayed-onward" }))))
      .toEqual("0: a relayed-onward allow on BYE, ACK breaks RFC 3261 §20 Table 2")
  })

  it("overlapping declarations load, a named header taking the row before \"*\"", async () => {
    const deltas = await run(load(tempFiles({
      solo: fileOf(declaration({ header: "*", reason: "any header" }), declaration({ reason: "named" }), declaration({ reason: "again" }))
    })))
    expect(declarationOf(deltas, headerProbe({ name: "x-route-tag", scope: { kind: "response", status: 486, cseqMethod: "INVITE" }, captured: ["a1"], inbound: true }))?.reason)
      .toEqual("named")
  })

  it("a file beside the shipped ones stands in for it", async () => {
    const shipped = tempFiles({ solo: fileOf() })
    const beside = tempFiles({ solo: fileOf(declaration()) }, ".header-deltas.json")
    const loaded = await run(load(shipped, beside))
    expect(loaded.declarations.map(declarationText)).toEqual(["X-Route-Tag|4xx to INVITE|lost"])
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

  it("carves the message an RFC MUST protects out of a status class, under \"*\" too", async () => {
    for (const header of ["Allow", "*"]) {
      const deltas = await loaded(declaration({ header }))
      expect(declarationOf(deltas, lostOn("Allow", { kind: "response", status: 403, cseqMethod: "INVITE" })), header).toBeDefined()
      expect(declarationOf(deltas, lostOn("Allow", { kind: "response", status: 405, cseqMethod: "INVITE" })), header).toBeUndefined()
    }
  })

  it("matches a header of its list; \"*\" any header, one the policy does not know included, but no stack-managed one", async () => {
    const listed = await loaded(declaration({ header: ["Warning", "x-route-tag"] }))
    const anyHeader = await loaded(declaration({ header: "*" }))
    const on486 = { kind: "response", status: 486, cseqMethod: "INVITE" } as const
    expect(declarationOf(listed, lostOn("Warning", on486))).toBeDefined()
    expect(declarationOf(listed, lostOn("Allow", on486))).toBeUndefined()
    expect(declarationOf(anyHeader, lostOn("X-Unheard-Of", on486))).toBeDefined()
    expect(declarationOf(anyHeader, lostOn("Via", on486))).toBeUndefined()
  })

  it("a declaration naming a stack-managed header loads and covers it, which \"*\" never does", async () => {
    const named = await loaded(declaration({ header: "v" }))
    const anyHeader = await loaded(declaration({ header: "*" }))
    const on486 = { kind: "response", status: 486, cseqMethod: "INVITE" } as const
    expect(declarationOf(named, lostOn("Via", on486))).toBeDefined()
    expect(declarationOf(anyHeader, lostOn("Via", on486))).toBeUndefined()
  })

  it("matches a response by a status class and a method of its lists, or any", async () => {
    const listed = await loaded(declaration({ message: { status: ["5xx", "6xx"], method: ["INVITE", "BYE"] } }))
    const anyResponse = await loaded(declaration({ message: { status: "any", method: "any" } }))
    const response = (status: number, cseqMethod: string) => lostOn("X-Route-Tag", { kind: "response", status, cseqMethod })
    expect(declarationOf(listed, response(603, "BYE"))).toBeDefined()
    expect(declarationOf(listed, response(486, "INVITE"))).toBeUndefined()
    expect(declarationOf(listed, response(503, "CANCEL"))).toBeUndefined()
    expect(declarationOf(anyResponse, response(180, "UPDATE"))).toBeDefined()
    expect(declarationOf(anyResponse, lostOn("X-Route-Tag", { kind: "request", method: "BYE", inDialog: true }))).toBeUndefined()
  })

  it("any request covers the initial INVITE only where initial says so", async () => {
    const initialInvite = lostOn("X-Route-Tag", { kind: "initial-invite" })
    const reInvite = lostOn("X-Route-Tag", { kind: "request", method: "INVITE", inDialog: true })
    const bye = lostOn("X-Route-Tag", { kind: "request", method: "BYE", inDialog: true })
    const anyRequest = await loaded(declaration({ message: { request: "any" } }))
    expect([initialInvite, reInvite, bye].map((probe) => declarationOf(anyRequest, probe) !== undefined)).toEqual([false, true, true])
    const withInitial = await loaded(declaration({ message: { request: "any", initial: true } }))
    expect([initialInvite, reInvite, bye].map((probe) => declarationOf(withInitial, probe) !== undefined)).toEqual([true, true, true])
    const listed = await loaded(declaration({ message: { request: ["INVITE", "BYE"], initial: false } }))
    expect([initialInvite, reInvite, bye].map((probe) => declarationOf(listed, probe) !== undefined)).toEqual([false, true, true])
  })

  it("toward matches the side the message goes to, never a probe on no leg", async () => {
    const deltas = await loaded(declaration({ toward: "caller" }))
    const at = { name: "X-Route-Tag", scope: { kind: "response", status: 486, cseqMethod: "INVITE" }, captured: ["a1"], inbound: true } as const
    expect(declarationOf(deltas, headerProbe({ ...at, leg: { role: "caller", direction: "to-caller" } }))).toBeDefined()
    expect(declarationOf(deltas, headerProbe({ ...at, leg: { role: "dialled", direction: "to-callee" } }))).toBeUndefined()
    expect(declarationOf(deltas, headerProbe(at))).toBeUndefined()
  })
})

describe("the row keys a declaration covers", () => {
  it("reads a declared row's key by header, message and delta", async () => {
    const deltas = await run(load(tempFiles({ solo: fileOf(declaration({ header: "*", message: { status: ["4xx", "5xx"], method: "INVITE" } })) })))
    const [wildcard] = deltas.declarations
    expect(["x-any|5xx to INVITE|lost", "x-any|5xx to INVITE|moved", "via|4xx to INVITE|lost", "x-any|5xx to BYE|lost"]
      .map((key) => coversKey(deltas, wildcard!, key))).toEqual([true, false, false, false])
  })
})
