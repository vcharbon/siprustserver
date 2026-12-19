/**
 * The example pack with no container, no database and no call. Its lane loads as the base's
 * campaign run reads it: a standing system on loopback, hosted with no runner part, every dial
 * left to the system's own routing, its media played in shape mode, the `container-log` collector
 * wired on it, informative, through the `container` part, whose name `FREESWITCH_CONTAINER`
 * states. Its case source yields the two basic calls, each dialling its own number, one hung up
 * by each party. Its manifest declares one campaign, named after the pack, over that source on
 * that lane. FreeSWITCH's configuration agrees with both: its one profile takes SIP at the
 * lane's ingress and its RTP on loopback, asks no authentication, no reliable provisional and no
 * session timer, and logs its SIP trace; its dialplan sends each number a case dials, whole, to
 * the lane's fixed called address, and nothing else.
 */
import { NodeServices } from "@effect/platform-node"
import { CaseSource, Collector, CollectorPlan, type CompiledCell, LaneCatalog, type LaneView } from "@sip/rig"
import { manifestOf } from "@sip/siprig/base-campaign"
import { declaredOf } from "@sip/siprig/base-campaigns"
import { laneBlockOf, readingOf, refusalOf } from "@sip/siprig/base-lane-hosting"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

/** The lane's id. */
const LANE = "freeswitch"

/** FreeSWITCH's whole configuration, as text. */
const CONFIGURATION = fs.readFileSync(path.join(PACK, "freeswitch/conf/freeswitch.xml"), "utf8")

/** The hosted lane of the pack as the base reads it, the part's variables read from `env`, and the catalog it is in. */
const laneOf = async (env: Readonly<Record<string, string>>) => {
  const catalog = await Effect.runPromise(
    LaneCatalog.load(readingOf(PACK), LaneCatalog.dirsUnder(PACK), env).pipe(Effect.provide(NodeServices.layer))
  )
  const lane = LaneCatalog.hosted(catalog, LANE)
  if (lane === undefined) throw new Error(`the pack holds no hosted lane ${LANE}`)
  return { catalog, lane: lane as LaneView.Hosted }
}

/** The pack's cells, as its manifest's case source yields them. */
const cells = (): Promise<ReadonlyArray<CompiledCell.CompiledCell>> => Effect.runPromise(CaseSource.load(path.join(PACK, "cases.ts")))

/** A node of a cell's flow. */
type FlowNode = CompiledCell.CompiledCell["document"]["flow"][number]

/** A step's leg, operation and message (its method, or its status and the method its CSeq names), and whether it carries a description. */
const stepOf = (node: FlowNode): string => {
  if (node.op !== "send" && node.op !== "expect") return node.op
  const { msg } = node
  return [node.leg, node.op, msg.method ?? `${msg.status} ${msg["cseq-method"]}`, ...(msg.body === undefined ? [] : ["with a description"])].join(" ")
}

/** The user part of the Request-URI the cell's INVITE dials. */
const dialledOf = (cell: CompiledCell.CompiledCell): string => {
  const invite = cell.document.flow.find((node) => node.op === "send" && node.msg.method === "INVITE")
  const ruri = invite?.op === "send" ? invite.msg.ruri : undefined
  const uri = typeof ruri === "object" && ruri !== null && "frozen" in ruri ? String(ruri.frozen) : ""
  return /^sip:([^@]+)@/.exec(uri)?.[1] ?? `no user in ${uri}`
}

/** The value of the profile parameter `name` in FreeSWITCH's configuration. */
const profileParam = (name: string): string | undefined => new RegExp(`<param name="${name}" value="([^"]*)"/>`).exec(CONFIGURATION)?.[1]

/** What the dialplan's one extension matches the dialled number against, and where it bridges a match. */
const dialplan = (): { readonly expression: RegExp; readonly bridged: string } => {
  const expression = /<condition field="destination_number" expression="([^"]+)">/.exec(CONFIGURATION)?.[1]
  const bridged = /<action application="bridge" data="sofia\/example\/\$1@([^"]+)"\/>/.exec(CONFIGURATION)?.[1]
  if (expression === undefined || bridged === undefined) throw new Error("the dialplan states no bridge of the dialled number")
  return { expression: new RegExp(expression), bridged }
}

/** The steps both calls open with: the INVITE with its offer, the system's 100, the INVITE reaching the called party, its 180 with no description reaching the caller, its 200 with its answer, both ACKs. */
const ANSWERED = [
  "A send INVITE with a description",
  "A expect 100 INVITE",
  "B expect INVITE with a description",
  "B send 180 INVITE",
  "A expect 180 INVITE",
  "B send 200 INVITE with a description",
  "A expect 200 INVITE with a description",
  "A send ACK",
  "B expect ACK"
]

describe("the example pack on a foreign system", () => {
  it("holds a standing lane on loopback, hosted with no runner part, its dials unpinned and its media in shape mode judged by audio", async () => {
    const { lane } = await laneOf({})
    expect(lane.sip.lifecycle).toBe("standing")
    expect(lane.loaded.lane.pacing?.campaign?.concurrency).toBe(2)
    expect(refusalOf(lane)).toBeNull()
    expect(JSON.stringify(laneBlockOf(lane, { egress: "callee", planes: ["signalling", "media"] }))).toBe(
      `{"kind":"hosted","name":"${LANE}","ingress":"127.0.0.1:5380","egress_endpoint":"callee","routes_itself":true,"sdp":"rewrite","media":"shape","media_judged_by":"audio"}`
    )
  })

  it("wires the container-log collector on the lane, informative, on the container FREESWITCH_CONTAINER names", async () => {
    const { catalog, lane } = await laneOf({})
    const planned = CollectorPlan.batchPlanOf(catalog.rig, lane.loaded, path.join(PACK, "batch"), "test")
    expect(planned.map((instance) => [instance.collector.name, Collector.isInformative(instance.collector.manifest)])).toEqual([["container-log", true]])
    expect(lane.loaded.parts.get("container")?.value).toEqual({ name: "siprig-freeswitch-example" })
    expect((await laneOf({ FREESWITCH_CONTAINER: "freeswitch-under-test" })).lane.loaded.parts.get("container")?.value).toEqual({
      name: "freeswitch-under-test"
    })
  })

  it("yields two basic calls with media, each dialling its own number, one hung up by each party", async () => {
    const yielded = await cells()
    expect(yielded.map((cell) => [cell.id, dialledOf(cell), cell.planes])).toEqual([
      ["caller-hangs-up", "5550101", ["signalling", "media"]],
      ["called-party-hangs-up", "5550102", ["signalling", "media"]]
    ])
    expect(yielded.map((cell) => cell.document.flow.map(stepOf))).toEqual([
      [...ANSWERED, "A send BYE", "B expect BYE", "B send 200 BYE", "A expect 200 BYE"],
      [...ANSWERED, "B send BYE", "A expect BYE", "A send 200 BYE", "B expect 200 BYE"]
    ])
    for (const cell of yielded) {
      expect(cell.document.media?.streams.map((stream) => [stream.leg, stream.sender, stream.packets]), cell.id).toEqual([
        ["A", "peer", 30],
        ["A", "sut", 30],
        ["B", "peer", 30],
        ["B", "sut", 30]
      ])
    }
  })

  it("declares one campaign, named after the pack, over its case source on its one lane", async () => {
    const manifest = await Effect.runPromise(manifestOf(PACK).pipe(Effect.provide(NodeServices.layer)))
    const { catalog } = await laneOf({})
    const declared = declaredOf(manifest)
    expect(declared.map((one) => [one.name, one.cases, one.lanes])).toEqual([[manifest.name, manifest.cases?.sources, [LANE]]])
    expect(declared[0]?.lanes?.every((lane) => LaneCatalog.find(catalog, lane) !== undefined)).toBe(true)
  })

  it("configures FreeSWITCH to take SIP at the lane's ingress and to send each number a case dials to the lane's called address", async () => {
    const { lane } = await laneOf({})
    const target = lane.loaded.lane.target
    expect(`${profileParam("sip-ip")}:${profileParam("sip-port")}`).toBe(target?.chain[0]?.caller_side)
    expect(target?.chain[0]?.called_side).toBe(target?.chain[0]?.caller_side)
    const { expression, bridged } = dialplan()
    expect([bridged]).toEqual(target?.called?.addresses)
    const dialled = (await cells()).map(dialledOf)
    expect(dialled.map((user) => expression.test(user))).toEqual([true, true])
    expect(["5550100", "5550103", "55501010", "15550101", "alice"].map((user) => expression.test(user))).toEqual([false, false, false, false, false])
  })

  it("configures FreeSWITCH's profile on loopback, with no authentication, no reliable provisional, no session timer, and its SIP trace in its log", () => {
    const params = ["sip-ip", "rtp-ip", "auth-calls", "enable-100rel", "enable-timer", "sip-trace"]
    expect(Object.fromEntries(params.map((name) => [name, profileParam(name)]))).toEqual({
      "sip-ip": "127.0.0.1",
      "rtp-ip": "127.0.0.1",
      "auth-calls": "false",
      "enable-100rel": "false",
      "enable-timer": "false",
      "sip-trace": "yes"
    })
    expect(/<map name="all" value="([^"]*)"\/>/.exec(CONFIGURATION)?.[1]?.split(",")).toContain("console")
  })
})
