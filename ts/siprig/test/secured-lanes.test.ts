/** What a lane file states of the SRTP of an end comes to: the lane block of a cell, the line of the generator, and what is said of keys a listener on the way can read. */
import { NodeServices } from "@effect/platform-node"
import { Lane, LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import { laneBlockOf } from "../src/base-lane-hosting.ts"
import { FuzzGenerator } from "../src/fuzz-generator.ts"
import { FuzzLane } from "../src/fuzz-lane.ts"
import { suspicionsOf } from "../src/lane-suspicions.ts"

const TLS = `transport = "tls"\nlistens = false\ncertificates = "certificates"\nname = "customer"\nsystem_name = "sbc.example"`

const loadedOf = (text: string) =>
  Result.map(Lane.parse("lab.toml", text), (lane) => ({ id: "lab", file: "lab.toml", lane, parts: new Map(), operations: new Map(), capabilities: new Set<string>() }))

/** A hosted lane whose caller's end states `caller` and its called end `called`. */
const read = (caller: string, called: string) =>
  Result.flatMap(
    loadedOf(
      `system = "192.0.2.10:5061"\n[caller]\nat = "192.0.2.20:5061"\n${TLS}\n${caller}\n[called]\nat = "192.0.2.21:5060"\n${called}\n` +
        `[correlation]\nstrategy = "to-user"\n[fuzz]\nmatch = "to-user"\n`
    ),
    (loaded) => LaneView.hostedOf(loaded, "simulated")
  )
const laneOf = (caller: string, called: string): LaneView.Hosted => Result.getOrThrow(read(caller, called))

const cellOf = (...planes: ReadonlyArray<"media">) => ({ egress: "192.0.2.21:5060", planes }) as unknown as Parameters<typeof laneBlockOf>[1]

const GCM = `srtp = ["AEAD_AES_128_GCM", "AES_CM_128_HMAC_SHA1_80"]`

describe("the SRTP of a lane's ends", () => {
  it.each([
    ["one end, every suite", "srtp = true", "", { caller: {} }],
    ["the other end, its suites in order", "", GCM, { called: { suites: ["AEAD_AES_128_GCM", "AES_CM_128_HMAC_SHA1_80"] } }],
    ["both ends", "srtp = true", GCM, { caller: {}, called: { suites: ["AEAD_AES_128_GCM", "AES_CM_128_HMAC_SHA1_80"] } }],
    ["neither, said so", "srtp = false", "", undefined],
    ["neither", "", "", undefined]
  ])("is in the block of a cell, whether or not it plays media: %s", (_, caller, called, srtp) => {
    const lane = laneOf(caller, called)
    expect(laneBlockOf(lane, cellOf("media"))).toMatchObject({ media: "shape" })
    expect((laneBlockOf(lane, cellOf("media")) as { srtp?: unknown }).srtp).toEqual(srtp)
    expect(laneBlockOf(lane, cellOf())).not.toHaveProperty("media")
    expect((laneBlockOf(lane, cellOf()) as { srtp?: unknown }).srtp).toEqual(srtp)
  })

  it("is that of a simulated lane too", () => {
    const text = `clock = "simulated"\n[target.caller]\nhost = "192.0.2.20"\nsrtp = true\n[target.called]\nhost = "192.0.2.21"\n` +
      `[[target.chain]]\nname = "system"\nmedia = true\ncall_id = "replaced"\ncaller_side = "192.0.2.10:5060"\ncalled_side = "192.0.2.10:5060"\n`
    const lane = Result.getOrThrow(Result.flatMap(loadedOf(text), LaneView.declaredOf))
    expect(laneBlockOf(lane, cellOf("media"))).toMatchObject({ srtp: { caller: {} } })
  })

  it.each([
    ["a suite it does not have", `srtp = ["AES_CM_128_HMAC_SHA1_32"]`, /srtp.*AEAD_AES_256_GCM/s],
    ["no suite", "srtp = []", /srtp/]
  ])("is refused where it names %s", (_, caller, says) => {
    expect(Result.match(read(caller, ""), { onFailure: ({ message }) => message, onSuccess: () => "read" })).toMatch(says)
  })
})

describe("the parties of a drawn call", () => {
  const argsOf = (caller: string, called: string, audio: boolean) =>
    FuzzGenerator.argsOf(Result.getOrThrow(FuzzLane.fuzzedOf(laneOf(caller, called))), { cells: "", calls: 1, cps: 1, seed: "1", audio }, "run")
  const srtpOf = (args: ReadonlyArray<string>) => args.flatMap((arg, at) => (arg === "--fuzz-srtp" ? [args[at + 1]] : []))

  it("talk under the SRTP of their ends", () => {
    expect(srtpOf(argsOf("srtp = true", GCM, true))).toEqual(["caller", "called=AEAD_AES_128_GCM,AES_CM_128_HMAC_SHA1_80"])
    expect(srtpOf(argsOf("", "", true))).toEqual([])
  })

  it("state none where they do not talk", () => {
    expect(srtpOf(argsOf("srtp = true", GCM, false))).toEqual([])
  })
})

describe("the keys of an end", () => {
  const said = async (caller: string, called: string) => {
    const all = await Effect.runPromise(suspicionsOf(laneOf(caller, called)).pipe(Effect.provide(NodeServices.layer)))
    return all.filter((one) => one.includes("SRTP"))
  }

  it("are said readable on the way where its SIP is not over TLS", async () => {
    expect(await said("", "srtp = true")).toEqual([expect.stringMatching(/^192\.0\.2\.21:5060 .*keys.*not over TLS/)])
    expect(await said("srtp = true", "")).toEqual([])
    expect(await said("", "")).toEqual([])
  })

  it("are said to be stated by nobody where its system carries no media", async () => {
    const lane = laneOf("srtp = true", "")
    const unread = { ...lane, chain: { ...lane.chain, media: false } }
    const all = await Effect.runPromise(suspicionsOf(unread).pipe(Effect.provide(NodeServices.layer)))
    expect(all.filter((one) => one.includes("SRTP"))).toEqual([expect.stringMatching(/^the SRTP of the caller .*carries no media/)])
  })
})
