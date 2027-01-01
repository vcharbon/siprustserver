/**
 * Lanes one end of which is over TLS or TCP, the other on UDP, each stated in
 * its file alone: the calls of a session and the drawn calls of a fuzz job in
 * both directions, on the one connection the party keeps; a connection lost and
 * an attempt of the system to connect, in the result of the run; what is said
 * of a system that takes no connection and of a certificate that is no good.
 *
 * The system is a node of two homes on loopback (`connections-lab node`), a
 * process of the test, one for both directions: it sends each party the calls
 * of the other. The suite builds and drops its own database
 * (`@sip/store/test-server`); `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import { FuzzGenerator } from "@sip/siprig/fuzz-generator"
import * as Effect from "effect/Effect"
import { type ChildProcess, execFileSync, spawn } from "node:child_process"
import * as fs from "node:fs"
import * as net from "node:net"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { CHECKOUT, FUZZ_BINARIES, skipping } from "./base-route.ts"
import { freeAddresses } from "./hosted-workspace.ts"
import { asked, CASES, onReference, opened, type Place, valued } from "./session-harness.ts"

const LAB = process.env["CONNECTIONS_LAB_BIN"] ?? path.join(CHECKOUT, "target/debug/connections-lab")
const DATABASE = await scratch("session_connections_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  Object.assign(process.env, { DATABASE_URL: urlFor(DATABASE), CALLFUZZ_BIN_DIR: FUZZ_BINARIES })
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

type Over = "tls" | "tcp"

/** The node's two homes and its two parties: `customer` on its trunk, `core` inside. */
interface Homes {
  readonly inside: string
  readonly trunk: string
  readonly customer: string
  readonly core: string
}

/** The keys of the customer's end. Over TCP nothing but its address names it, so the system opens a connection of its own for what it sends it, and the customer `listens`; over TLS its certificate does, and it need not. */
const customerEnd = (over: Over, at: string, listens = over === "tcp"): string =>
  [
    `at = "${at}"`,
    `transport = "${over}"`,
    ...(listens ? [] : ["listens = false"]),
    ...(over === "tls" ? [`certificates = "../certificates"`, `name = "alice"`, `system_name = "node.example"`] : [])
  ].join("\n")

/** What both lane files end with: how calls are told apart, and the drawn calls whose outcome no race decides. */
const TAIL = `
[correlation]
strategy = "to-user"
window_ms = 300
[fuzz]
match = "to-user"
black_box = true
cells = "end=caller-bye|callee-bye|cancel-after-1xx|bye-before-ack,talk=short"
rates = ["refer=0", "nat=0", "origin-break=0"]
`

/** The lane of the calls from the customer to the core. */
const fromCustomer = ({ core, customer, inside, trunk }: Homes, over: Over, listens?: boolean): string =>
  `system = { caller_side = "${trunk}", called_side = "${inside}" }\ncalled = "${core}"\n[caller]\n${customerEnd(over, customer, listens)}\n${TAIL}`

/** The lane of the calls from the core to the customer: the same, its ends swapped. */
const toCustomer = ({ core, customer, inside, trunk }: Homes, over: Over, listens?: boolean): string =>
  `system = { caller_side = "${inside}", called_side = "${trunk}" }\ncaller = "${core.split(":")[0]}"\n[called]\n${customerEnd(over, customer, listens)}\n${TAIL}`

/** The certificates of `names` made in `dir`, under an authority of their own. */
const certify = (dir: string, ...names: ReadonlyArray<string>): void => void execFileSync(LAB, ["certificates", dir, ...names])

/** The node at `homes`, its trunk over `over`, the core on its home over TCP at `peers` where stated; resolves once it takes calls. */
const serving = ({ core, customer, inside, trunk }: Homes, over: Over, certificates: string, metrics: string, peers?: string) =>
  Effect.acquireRelease(
    Effect.callback<ChildProcess, Error>((resume) => {
      const child = spawn(
        LAB,
        ["node", "--dir", certificates, "--inside", inside, "--trunk", trunk, "--alice", customer, "--bob", core, "--metrics", metrics, ...(over === "tcp" ? ["--plain"] : []), ...(peers === undefined ? [] : ["--peers", peers])],
        { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, RUST_LOG: "warn" } }
      )
      child.stdout!.on("data", (chunk: Buffer) => chunk.toString().includes("serving") && resume(Effect.succeed(child)))
      child.once("exit", (code) => resume(Effect.fail(new Error(`the node exited ${code} before it served`))))
    }),
    (child) => Effect.sync(() => child.kill("SIGKILL"))
  )

/** Homes on free addresses of `place`, and the certificates of its lanes. */
const homesAt = (place: Place) =>
  Effect.promise(async () => {
    const [inside, core, trunk, customer, metrics] = await freeAddresses(["udp", "udp", "tcp", "tcp", "tcp"])
    const certificates = path.join(place.workspace, "certificates")
    certify(certificates, "alice", "node.example")
    return { homes: { inside: inside!, trunk: trunk!, customer: customer!, core: core! }, certificates, metrics: metrics! }
  })

const lane = (place: Place, id: string, text: string): void => fs.writeFileSync(path.join(place.workspace, "lanes", `${id}.toml`), text)

interface Event {
  readonly party: string
  readonly happened: string
  readonly isOwn: boolean
}

/** What became of the connections that the parties opened in the run whose files are under `dir`: the events of each `connections.jsonl`. */
const connectionsUnder = (dir: string): ReadonlyArray<Event> =>
  fs.readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((file) => path.basename(file) === "connections.jsonl" && !file.includes("bundles"))
    .flatMap((file) => fs.readFileSync(path.join(dir, file), "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line) as Event))
    .filter(({ happened, isOwn }) => isOwn || happened === "refused")

const linesOf = (file: string): ReadonlyArray<Record<string, unknown>> =>
  fs.readFileSync(file, "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line))

/** The suite each leg of the cell at `bundle` was heard under. */
const suitesOf = (bundle: string): ReadonlyArray<string | undefined> =>
  JSON.parse(fs.readFileSync(path.join(bundle, "media.json"), "utf8")).figures.legs.map(({ srtp }: { readonly srtp?: { readonly suite: string } }) => srtp?.suite)

/** What the batch processes of a session wrote. */
const standsOf = (place: Place, session: string): string => path.join(place.root, "mcp", session, "lanes")

/** A call, `talked`, in which both parties talk. */
const TALKED = `
import { MediaCall } from "@sip/reference-pack/calls/shared/media/kit.ts"
const call = new MediaCall({ reinvites: "relayed" }, "sip:5550191@biloxi.example.com")
const { answered, acked } = call.connect()
call.says("A", answered).talk({ ms: 600 })
call.says("B", acked).talk({ ms: 600 })
call.hangUp(acked, 900)
const talked = call.cell({ title: "talked", note: "both talk" })
`

const THREE = `three({ ringsMs: 50, holdsMs: 500 })`

/** The run of `cases`, three calls where absent, on `id`. */
const run = (place: Place, session: string, id: string, cases = THREE) =>
  valued(place, session, `${CASES}const ran = yield* run(${cases}, { lane: "${id}" })`, "[ran.passed, ran.failed, ran.notes, ran.results.flatMap((one) => one.failures)]")

/** The state of a fuzz job on `id`, its calls over, and the ways they failed; its parties talk where `audio` says so. */
const drawn = (place: Place, session: string, id: string, audio = false) =>
  Effect.gen(function*() {
    const started = yield* asked(place, session, `yield* fuzz({ lane: "${id}", calls: 20, cps: 10, seed: 1, audio: ${audio} })`)
    if (started._tag !== "Job") return yield* Effect.die(new Error(JSON.stringify(started, null, 2)))
    const read = yield* valued(
      place,
      session,
      `const ended${started.id} = yield* (yield* job(${started.id})).ended()\nconst log${started.id} = yield* ended${started.id}.log()`,
      `[ended${started.id}.state, ended${started.id}.over, ended${started.id}.state === "done" ? (yield* ended${started.id}.failures()).map(({ line }) => line) : log${started.id}]`
    )
    return { read, log: yield* valued(place, session, "", `log${started.id}`), dir: path.join(place.workspace, "runs", "_jobs", String(started.id)) }
  })

/** The triage the replay `said` it wrote, each failed call's messages with their times in it. The test's run and its files go with it. */
const triageOf = (said: string): string | undefined => {
  const at = /^read (.*TRIAGE\.md)$/m.exec(said)?.[1]
  return at === undefined ? undefined : fs.readFileSync(at, "utf8")
}

const only = (party: string) => [{ party, happened: "opened", isOwn: true }]

describe.skipIf(!served || skipping)("a lane one end of which is on connections", () => {
  it.each(["tls", "tcp"] as const)("calls from a customer on %s to a core on UDP, on the one connection the customer keeps, called and drawn, and a drawn one again", (over) =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        yield* serving(homes, over, certificates, metrics)
        lane(place, "from-customer", fromCustomer(homes, over))
        const { id } = yield* opened(place)
        expect(yield* run(place, id, "from-customer")).toEqual([3, 0, [], []])
        const stood = standsOf(place, id)
        expect(connectionsUnder(stood)).toMatchObject(only(homes.customer))

        const { dir, read } = yield* drawn(place, id, "from-customer")
        expect(read).toEqual(["done", 20, []])
        expect(connectionsUnder(dir)).toMatchObject(only(homes.customer))

        const { seed } = JSON.parse(fs.readFileSync(path.join(dir, "fuzz", "draws.jsonl"), "utf8").split("\n")[0]!)
        const again = yield* FuzzGenerator.ran(path.join(FUZZ_BINARIES, "callfuzz-out"), ["replay", path.join(dir, "fuzz"), seed])
        expect([again.code, again.said], triageOf(again.said)).toEqual([0, expect.stringMatching(/\b0 of 1\b/)])
      })))

  it("calls from a core on UDP to a customer on TLS never connected to, on the one connection the customer opened, called and drawn", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        yield* serving(homes, "tls", certificates, metrics)
        lane(place, "to-customer", toCustomer(homes, "tls"))
        const { id } = yield* opened(place)
        expect(yield* run(place, id, "to-customer")).toEqual([3, 0, [], []])
        expect(connectionsUnder(standsOf(place, id))).toMatchObject(only(homes.customer))

        const { dir, read } = yield* drawn(place, id, "to-customer")
        expect(read).toEqual(["done", 20, []])
        expect(connectionsUnder(dir)).toMatchObject(only(homes.customer))
      })))

  it.each(["tls", "tcp"] as const)("calls from a core on UDP to a customer on %s that listens", (over) =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        yield* serving(homes, over, certificates, metrics)
        lane(place, "to-customer", toCustomer(homes, over, true))
        const { id } = yield* opened(place)
        expect(yield* run(place, id, "to-customer")).toEqual([3, 0, [], []])
      })))

  it("a customer on TLS that calls, then is called on the same connection in the same case", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        yield* serving(homes, "tls", certificates, metrics)
        lane(place, "from-customer", fromCustomer(homes, "tls"))
        const { id } = yield* opened(place)
        expect(yield* run(place, id, "from-customer", "thereAndBack")).toEqual([1, 0, [], []])
        expect(connectionsUnder(standsOf(place, id))).toMatchObject(only(homes.customer))
      })))

  it("tells in the result of a run that passes that the lane's authority does not vouch for the customer", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        const strangers = path.join(place.workspace, "strangers")
        certify(strangers, "alice")
        fs.cpSync(certificates, `${certificates}-of-the-node`, { recursive: true })
        fs.appendFileSync(path.join(`${certificates}-of-the-node`, "ca.pem"), fs.readFileSync(path.join(strangers, "ca.pem")))
        for (const file of ["alice.pem", "alice.key"]) fs.copyFileSync(path.join(strangers, file), path.join(certificates, file))
        yield* serving(homes, "tls", `${certificates}-of-the-node`, metrics)
        lane(place, "from-customer", fromCustomer(homes, "tls"))
        const { id } = yield* opened(place)
        const [passed, , notes] = yield* run(place, id, "from-customer")
        expect(passed).toBe(3)
        expect(notes).toEqual([expect.stringMatching(/^warning: .*alice\.pem .*ca\.pem does not vouch for/)])
        expect(yield* run(place, id, "from-customer")).toEqual([3, 0, [], []])
      })))

  it("calls from a customer on TLS to a core on TCP", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        const [peers] = yield* Effect.promise(() => freeAddresses(["tcp"]))
        yield* serving(homes, "tls", certificates, metrics, peers)
        const text = fromCustomer({ ...homes, inside: peers! }, "tls").replace(`called = "${homes.core}"\n`, "").replace("[correlation]", `[called]\nat = "${homes.core}"\ntransport = "tcp"\n[correlation]`)
        lane(place, "from-customer", text)
        const { id } = yield* opened(place)
        expect(yield* run(place, id, "from-customer")).toEqual([3, 0, [], []])
        expect(connectionsUnder(standsOf(place, id)).map(({ party }) => party).toSorted()).toEqual([homes.core, homes.customer].toSorted())
      })))

  it("calls whose parties talk under SRTP, from a customer on TLS to a core on UDP whose keys are told to be readable, called and drawn", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        yield* serving(homes, "tls", certificates, metrics)
        const text = fromCustomer(homes, "tls")
          .replace(`called = "${homes.core}"\n`, "")
          .replace("[caller]", "[caller]\nsrtp = true")
          .replace("[correlation]", `[called]\nat = "${homes.core}"\nsrtp = ["AEAD_AES_128_GCM"]\n[correlation]`)
        lane(place, "from-customer", text)
        const { id } = yield* opened(place)
        const [passed, failed, notes, failures, [bundle]] = yield* valued(
          place,
          id,
          `${TALKED}const ran = yield* run(talked, { lane: "from-customer" })`,
          "[ran.passed, ran.failed, ran.notes, ran.results.flatMap((one) => one.failures), ran.results.map(({ bundle }) => bundle)]"
        )
        expect([passed, failed, failures]).toEqual([1, 0, []])
        expect(notes).toEqual([expect.stringMatching(new RegExp(`^warning: .*${homes.core} states the keys of its SRTP in its descriptions, and its SIP is not over TLS`))])
        expect(suitesOf(bundle)).toEqual(["AEAD_AES_128_GCM", "AEAD_AES_128_GCM"])

        const { dir, read } = yield* drawn(place, id, "from-customer", true)
        expect(read).toEqual(["done", 20, []])
        const said = fs.readFileSync(path.join(dir, "fuzz", "message-log.jsonl"), "utf8")
        for (const suite of ["AEAD_AES_256_GCM", "AEAD_AES_128_GCM"]) expect(said).toMatch(new RegExp(`a=crypto:\\d+ ${suite} inline:`))
        expect(said).toContain("RTP/SAVP")
        const heard = linesOf(path.join(dir, "fuzz", "audio.jsonl"))
        expect(heard.some(({ talked }) => talked === true)).toBe(true)
        expect(heard.flatMap(({ findings }) => findings)).toEqual([])
      })))

  it("tells in the result of a run the connection lost and the attempts to connect to a party that does not listen, each once", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes, metrics } = yield* homesAt(place)
        yield* serving(homes, "tcp", certificates, metrics)
        const cut = yield* cuttable(homes.trunk)
        lane(place, "from-customer", fromCustomer({ ...homes, trunk: cut.at }, "tcp", false))
        const { id } = yield* opened(place)
        const [first, , suspected] = yield* run(place, id, "from-customer")
        expect(first).toBe(3)
        expect(suspected).toEqual([expect.stringMatching(new RegExp(`^warning: .*${homes.customer} .*does not listen`))])

        cut.now()
        yield* connectedTo(homes.customer)
        const [passed, , notes] = yield* run(place, id, "from-customer")
        expect(passed).toBe(3)
        expect(notes).toEqual([
          expect.stringMatching(new RegExp(`the connection of ${homes.customer} to ${cut.at} was closed by the other end, and opened again after \\d+ ms`)),
          expect.stringMatching(new RegExp(`tried once to connect to a party that does not listen`))
        ])
        expect(yield* run(place, id, "from-customer")).toEqual([3, 0, [], []])
      })))

  it("says that nothing takes a connection where the lane has the system, and which certificate its authority does not vouch for", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { certificates, homes } = yield* homesAt(place)
        certify(path.join(place.workspace, "strangers"), "alice")
        for (const file of ["alice.pem", "alice.key"]) fs.copyFileSync(path.join(place.workspace, "strangers", file), path.join(certificates, file))
        lane(place, "from-customer", fromCustomer(homes, "tls"))
        const { id } = yield* opened(place)
        const refused = yield* asked(place, id, `${CASES}yield* run(answered, { lane: "from-customer" })`)
        expect(refused).toMatchObject({ _tag: "Failed", error: { tag: "LaneUnready" } })
        const said = JSON.stringify(refused)
        expect(said).toContain(`nothing takes a connection at ${homes.trunk}`)
        expect(said).toMatch(/alice\.pem .*ca\.pem does not vouch for/)
      })))
})

/** A way to `to` whose connections the test cuts. */
const cuttable = (to: string) =>
  Effect.acquireRelease(
    Effect.callback<{ readonly at: string; readonly now: () => void; readonly close: () => void }>((resume) => {
      const open = new Set<net.Socket>()
      const [host, port] = to.split(":")
      const server = net.createServer((taken) => {
        const beyond = net.connect(Number(port), host)
        for (const [one, other] of [[taken, beyond], [beyond, taken]] as const) {
          open.add(one)
          one.on("error", () => other.destroy())
          one.on("close", () => other.destroy())
          one.pipe(other)
        }
      })
      const now = () => {
        for (const one of open) one.destroy()
        open.clear()
      }
      server.listen(0, "127.0.0.1", () =>
        resume(Effect.succeed({ at: `127.0.0.1:${(server.address() as net.AddressInfo).port}`, now, close: () => (now(), server.close()) })))
    }),
    ({ close }) => Effect.sync(close)
  )

/** One connection asked of `at`, over once it is ended there. */
const connectedTo = (at: string): Effect.Effect<void> =>
  Effect.callback((resume) => {
    const [host, port] = at.split(":")
    const socket = net.connect(Number(port), host)
    socket.on("error", () => undefined)
    socket.resume()
    socket.once("close", () => resume(Effect.void))
  })
