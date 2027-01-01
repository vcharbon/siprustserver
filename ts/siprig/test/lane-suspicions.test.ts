/** What a lane with a party on TLS is suspected of before its calls: its certificates against the time and the authority, and a loss of messages a connection does not have. */
import { NodeServices } from "@effect/platform-node"
import { Lane, LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as TestClock from "effect/testing/TestClock"
import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { suspicionsOf, unlostOf, unreached } from "../src/lane-suspicions.ts"

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), "lane-suspicions-"))
afterAll(() => fs.rmSync(DIR, { recursive: true, force: true }))

const DAY = 86_400_000

const openssl = (...args: ReadonlyArray<string>) => void execFileSync("openssl", args, { cwd: DIR, stdio: "ignore" })
const authority = (name: string) =>
  openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650", "-subj", `/CN=${name}`, "-keyout", `${name}.key`, "-out", `${name}.pem`)

beforeAll(() => {
  authority("ca")
  authority("stranger")
  openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=customer", "-keyout", "customer.key", "-out", "customer.csr")
  openssl("x509", "-req", "-in", "customer.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30", "-out", "customer.pem")
})

/** The lane of a party on TLS named `name`, its drawn calls taking `rates`; its system is at an address of documentation. */
const laneOf = (
  name: string,
  rates = "",
  over = `transport = "tls"\nlistens = false\ncertificates = "."\nname = "${name}"\nsystem_name = "sbc.example"`
): LaneView.Hosted => {
  const file = path.join(DIR, "lab.toml")
  const text = `system = "192.0.2.10:5061"\ncalled = "192.0.2.21:5060"\n[caller]\nat = "127.0.0.1:5061"\n${over}\n` +
    `[correlation]\nstrategy = "to-user"\n[fuzz]\nmatch = "to-user"\n${rates}\n`
  return Result.getOrThrow(Result.flatMap(Lane.parse(file, text), (lane) =>
    LaneView.hostedOf({ id: "lab", file, lane, parts: new Map(), operations: new Map(), capabilities: new Set() }, "simulated")))
}

/** What is said of the certificates of the party `name`, `days` from now. */
const certificatesOf = (name: string, days: number) =>
  Effect.gen(function*() {
    yield* TestClock.setTime(Date.now() + days * DAY)
    const [said] = yield* Effect.all([suspicionsOf(laneOf(name)), TestClock.adjust("1 minute")], { concurrency: "unbounded" })
    return said.filter((one) => one.includes("certificate"))
  }).pipe(Effect.provide(TestClock.layer()), Effect.provide(NodeServices.layer), Effect.runPromise)

describe("the certificate of a party", () => {
  it("is suspected of nothing in its dates and signed by the authority", async () => {
    expect(await certificatesOf("customer", 1)).toEqual([])
  })

  it("is said expired past its last day", async () => {
    expect(await certificatesOf("customer", 40)).toEqual([expect.stringMatching(/customer\.pem expired on /)])
  })

  it("is said unknown to an authority that did not sign it", async () => {
    expect(await certificatesOf("stranger", 1)).toEqual([expect.stringMatching(/stranger\.pem is one that .*ca\.pem does not vouch for/)])
  })
})

it("a party that does not listen is said unreached over TCP, where nothing else tells the system its connection", () => {
  const over = (transport: string, listens: string) => unreached(laneOf("customer", "", `transport = "${transport}"\n${listens}`))
  expect(over("tcp", "listens = false")).toEqual([expect.stringMatching(/^127\.0\.0\.1:5061 is over TCP and does not listen/)])
  expect(over("tcp", "")).toEqual([])
  expect(unreached(laneOf("customer"))).toEqual([])
})

it("a loss of messages is said to do nothing on a connection, where one is drawn", () => {
  const said = (rates: string, cells: string) => {
    const lane = laneOf("customer", rates)
    return unlostOf(lane, lane.fuzz!, cells)
  }
  expect(said(`rates = ["lost-message=0.1"]`, "")).toContain("nothing is lost of what goes to or from 127.0.0.1:5061")
  expect(said("", "end=caller-bye,lost-message:bye")).toContain("lost-message:bye")
  expect(said(`rates = ["lost-message=0", "refer=0.5"]`, "end=caller-bye")).toBeUndefined()
})
