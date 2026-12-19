/**
 * The lanes of a root load against the rig path: each lane file in `lane.v1`,
 * each part it names validated against its kind's schema, each operation it
 * binds resolved, its capabilities derived from its clock, its backend mode,
 * its parts and its bindings. A file at fault refuses, naming the file and the
 * dotted field; the lanes of one job naming two files of a shared kind refuse.
 */
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import * as Lane from "../src/lane.js"
import * as Lanes from "../src/lanes.js"
import type { Refusal } from "../src/manifest-file.js"
import * as RigPath from "../src/rig-path.js"
import { type Entry, run, SCRIPT, tree } from "./tree.js"

const made: Array<string> = []

const root = (files: Readonly<Record<string, Entry>>): string => {
  const dir = tree(files)
  made.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

/** A records store: where a system writes its records, shared by the lanes of a job, readable once it names a reader. */
const RECORDS_STORE = JSON.stringify({
  "x-siprig": { shared: true, capabilities: { "records-readable": { reader: true }, "records-writable": { mode: ["append", "reset"] } } },
  type: "object",
  additionalProperties: false,
  required: ["address"],
  properties: {
    address: { type: "string", pattern: "^[^\\s:]+:\\d{1,5}$" },
    mode: { enum: ["read-only", "append", "reset"] },
    reader: {
      type: "object",
      additionalProperties: false,
      required: ["user"],
      properties: { user: { type: "string", minLength: 1 }, password: { type: "string" } }
    }
  }
})

/** A worker pool: the processes a system runs on, one per lane. */
const WORKER_POOL = JSON.stringify({ type: "object", required: ["size"], properties: { size: { type: "integer", minimum: 1 } } })

const OPERATION =
  `schema = "operation.v1"\nname = "restart-worker"\nneeds = ["worker-pool"]\n[params]\nsignal = "SIGTERM"\ncodes = [480]\n[run]\ninject = "./inject"\nheal = "./heal"\n`

/** A workspace holding the part schemas, one operation, and `files`. */
const workspace = (files: Readonly<Record<string, Entry>>) =>
  root({
    "parts/records-store.schema.json": RECORDS_STORE,
    "parts/worker-pool.schema.json": WORKER_POOL,
    "operations/restart-worker/operation.toml": OPERATION,
    "operations/restart-worker/inject": SCRIPT,
    "operations/restart-worker/heal": SCRIPT,
    ...files
  })

/** A real lane's target: one element on one socket for both sides, its endpoints bound on one host at both ends, `called` its called end. */
const TARGET = (called = `host = "192.0.2.1"`): string =>
  `[[target.chain]]\nname = "b2bua"\ncaller_side = "192.0.2.10:5060"\ncalled_side = "192.0.2.10:5060"\nmedia = false\ncall_id = "replaced"\n` +
  `[target.caller]\nhost = "192.0.2.1"\n[target.called]\n${called}\n`

const REAL = (mode: string, extra = "", called?: string): string =>
  `schema = "lane.v1"\nclock = "real"\n${extra}\n[sip]\nlifecycle = "standing"\n${TARGET(called)}` +
  `[backend]\nmode = "${mode}"\n${mode === "none" ? "" : `listen = "192.0.2.1:8080"\n`}` +
  `[backend.http_budget]\nnew_call_ms = 200\nfollow_up_ms = 200\ntransit_ms = 1\n`

const SIMULATED = (extra = ""): string => `schema = "lane.v1"\nclock = "simulated"\n${extra}\n`

/** A simulated lane's `[target]` laying out its whole fabric: two sides, the caller host, two fixed called addresses. */
const FABRIC = `[[target.chain]]\nname = "b2bua"\ncaller_side = "192.0.2.10:5060"\ncalled_side = "192.0.2.11:5060"\nmedia = false\ncall_id = "replaced"\n` +
  `[target.caller]\nhost = "192.0.2.1"\n[target.called]\naddresses = ["192.0.2.20:5060", "192.0.2.21:5060"]\n`

const STORE_A = `address = "192.0.2.20:6379"\nmode = "append"\n[reader]\nuser = "reader"\n`

const loaded = (dir: string, env: Readonly<Record<string, string>> = {}, inProcess: ReadonlyArray<string> = []) =>
  run(Effect.flatMap(RigPath.load({ workspace: dir }), (rig) => Effect.map(Lanes.load(rig, dir, env, inProcess), (read) => ({ rig, ...read }))))

/** A batch collector answering `records`, as a workspace holds it. */
const RECORDS_COLLECTOR: Readonly<Record<string, Entry>> = {
  "collectors/records/collector.toml":
    `schema = "collector.v1"\nname = "records"\nscope = "batch"\nanswers = ["records"]\n[run]\ncollect = "./collect"\n`,
  "collectors/records/collect": SCRIPT
}

const refusalOf = async (dir: string, env: Readonly<Record<string, string>> = {}): Promise<Refusal | undefined> => {
  const result = await loaded(dir, env)
  return Result.isFailure(result) ? result.failure : undefined
}

const lanesOf = async (dir: string, env: Readonly<Record<string, string>> = {}) => {
  const result = await loaded(dir, env)
  if (Result.isFailure(result)) throw new Error(result.failure.message)
  return result.success
}

describe("the lanes of a root", () => {
  it("derive each lane's capabilities from its clock, its backend mode, its parts and its bindings", async () => {
    const dir = workspace({
      "lanes/served.toml": REAL("served", `order = 2\n[parts]\nrecords-store = "a"\nworker-pool = "small"\n[operations]\nrestart = "restart-worker"`),
      "lanes/proxied.toml": REAL("proxied", `order = 1\n[parts]\nrecords-store = "b"`),
      "lanes/off-path.toml": REAL("none"),
      "lanes/in-process.toml": SIMULATED(`[parts]\nrecords-store = "a"`),
      "targets/records-store/a.toml": STORE_A,
      "targets/records-store/b.toml": `address = "192.0.2.21:6379"\n`,
      "targets/worker-pool/small.toml": `size = 2\n`
    })
    const { lanes } = await lanesOf(dir)
    expect(lanes.map((lane) => [lane.id, [...lane.capabilities].sort()])).toEqual([
      ["proxied", ["real-clock", "routing-visible"]],
      ["served", ["operation:restart", "real-clock", "records-readable", "records-writable", "routing-visible", "scripted-routing"]],
      ["in-process", ["paused-clock", "records-readable", "records-writable", "routing-visible", "scripted-routing"]],
      ["off-path", ["real-clock"]]
    ])
    const served = lanes.find((lane) => lane.id === "served")
    expect(served?.parts.get("records-store")).toEqual({
      kind: "records-store",
      name: "a",
      file: path.join(dir, "targets/records-store/a.toml"),
      value: { address: "192.0.2.20:6379", mode: "append", reader: { user: "reader" } }
    })
    expect(served?.operations.get("restart")?.file).toBe(path.join(dir, "operations/restart-worker/operation.toml"))
  })

  it("name the operations a cell asks for that a lane binds none of: a cell asking for one is not runnable there", async () => {
    const dir = workspace({
      "lanes/served.toml": REAL("served", `[parts]\nworker-pool = "small"\n[operations]\nrestart = "restart-worker"`),
      "lanes/proxied.toml": REAL("proxied"),
      "targets/worker-pool/small.toml": `size = 2\n`
    })
    const { lanes } = await lanesOf(dir)
    const asked = ["restart", "partition", "restart", "freeze"]
    expect(lanes.map((lane) => [lane.id, Lanes.unboundOf(lane, asked)])).toEqual([
      ["proxied", ["freeze", "partition", "restart"]],
      ["served", ["freeze", "partition"]]
    ])
    expect(Lanes.unboundOf(lanes.find((lane) => lane.id === "served")!, ["restart"])).toEqual([])
  })

  it("bind a name to an operation with parameters of the lane's own, which override the manifest's for a step", async () => {
    const dir = workspace({
      "lanes/served.toml": REAL(
        "served",
        `[parts]\nworker-pool = "small"\n[operations]\nrestart = "restart-worker"\n[operations.kill]\noperation = "restart-worker"\nparams = { signal = "SIGKILL" }`
      ),
      "targets/worker-pool/small.toml": `size = 2\n`
    })
    const { lanes } = await lanesOf(dir)
    const served = lanes.find((lane) => lane.id === "served")!
    expect([...served.capabilities].filter((one) => one.startsWith("operation:")).sort()).toEqual(["operation:kill", "operation:restart"])
    expect(served.operations.get("kill")?.file).toBe(path.join(dir, "operations/restart-worker/operation.toml"))
    expect(served.operationParams?.get("kill")).toEqual({ signal: "SIGKILL" })
    expect(served.operationParams?.get("restart")).toBeUndefined()
    const unnamed = workspace({ "lanes/served.toml": REAL("served", `[operations.kill]\nparams = { signal = "SIGKILL" }`) })
    expect((await refusalOf(unnamed))?.reason).toMatch(/^operations\.kill/)
  })

  it("refuses a binding's parameter its operation's manifest does not declare, or of another type", async () => {
    const bound = (params: string) =>
      workspace({
        "lanes/served.toml": REAL("served", `[parts]\nworker-pool = "small"\n[operations.kill]\noperation = "restart-worker"\nparams = ${params}`),
        "targets/worker-pool/small.toml": `size = 2\n`
      })
    const typo = bound(`{ signl = "SIGKILL" }`)
    const refusal = await refusalOf(typo)
    expect(refusal?.reason).toBe("operations.kill.params.signl: the operation's [params] declares no signl")
    expect(refusal?.files).toEqual([path.join(typo, "lanes/served.toml"), path.join(typo, "operations/restart-worker/operation.toml")])
    expect((await refusalOf(bound(`{ signal = 9 }`)))?.reason).toBe(
      "operations.kill.params.signal: a number, where the operation's [params] states a string"
    )
  })

  it("refuses a binding's array parameter whose elements are of another type than the manifest's, and a key only an object's prototype holds", async () => {
    const bound = (params: string) =>
      workspace({
        "lanes/served.toml": REAL("served", `[parts]\nworker-pool = "small"\n[operations.kill]\noperation = "restart-worker"\nparams = ${params}`),
        "targets/worker-pool/small.toml": `size = 2\n`
      })
    const { lanes } = await lanesOf(bound(`{ codes = [486, 603] }`))
    expect(lanes.find((lane) => lane.id === "served")?.operationParams?.get("kill")).toEqual({ codes: [486, 603] })
    expect((await refusalOf(bound(`{ codes = ["480"] }`)))?.reason).toBe(
      "operations.kill.params.codes: an array of string, where the operation's [params] states an array of number"
    )
    expect((await refusalOf(bound(`{ codes = 480 }`)))?.reason).toBe(
      "operations.kill.params.codes: a number, where the operation's [params] states an array of number"
    )
    expect((await refusalOf(bound(`{ codes = [{ a = 1 }] }`)))?.reason).toMatch(/^operations\.kill\.params\.codes\[0\]: /)
    expect((await refusalOf(bound(`{ constructor = "x" }`)))?.reason).toBe(
      "operations.kill.params.constructor: the operation's [params] declares no constructor"
    )
  })

  it("refuses a part file that breaks its schema, naming the file and the field", async () => {
    const lane = { "lanes/served.toml": REAL("served", `[parts]\nrecords-store = "a"`) }
    const file = (dir: string) => path.join(dir, "targets/records-store/a.toml")
    const badPort = workspace({ ...lane, "targets/records-store/a.toml": `address = "192.0.2.20"\n` })
    const refusal = await refusalOf(badPort)
    expect(refusal?.files).toEqual([file(badPort)])
    expect(refusal?.reason).toMatch(/^address: Expected a string matching/)
    const nested = workspace({ ...lane, "targets/records-store/a.toml": `address = "h:1"\n[reader]\npassword = "x"\n` })
    expect((await refusalOf(nested))?.message).toBe(`${file(nested)}: reader.user: Missing key`)
    const excess = workspace({ ...lane, "targets/records-store/a.toml": `address = "h:1"\ncolour = "blue"\n` })
    expect((await refusalOf(excess))?.message).toBe(`${file(excess)}: colour: not a key of this file`)
    const notToml = workspace({ ...lane, "targets/records-store/a.toml": `address = \n` })
    expect((await refusalOf(notToml))?.reason).toMatch(/^not TOML: /)
  })

  it("reads a part's ${VAR} references from the environment the load states, before its schema judges it", async () => {
    const lane = { "lanes/served.toml": REAL("served", `[parts]\nrecords-store = "a"`) }
    const stating = (text: string) => workspace({ ...lane, "targets/records-store/a.toml": text })
    const valueOf = async (dir: string, env: Readonly<Record<string, string>>) => (await lanesOf(dir, env)).lanes[0]?.parts.get("records-store")?.value
    const referring = stating(`address = "\${STORE_HOST:-192.0.2.20}:\${STORE_PORT}"\n[reader]\nuser = "\${STORE_USER:-reader}"\n`)
    expect(await valueOf(referring, { STORE_HOST: "192.0.2.21", STORE_PORT: "6379" })).toEqual({
      address: "192.0.2.21:6379",
      reader: { user: "reader" }
    })
    expect(await valueOf(referring, { STORE_PORT: "6380", STORE_USER: "auditor" })).toEqual({
      address: "192.0.2.20:6380",
      reader: { user: "auditor" }
    })
    expect(await valueOf(stating(`address = "192.0.2.20:6379"\n[reader]\nuser = "$USER"\n`), { USER: "x" })).toEqual({
      address: "192.0.2.20:6379",
      reader: { user: "$USER" }
    })
    expect((await refusalOf(referring, { STORE_PORT: "port" }))?.reason).toMatch(/^address: Expected a string matching/)
    const malformed = stating(`address = "\${STORE_HOST:-\${HOST}}:6379"\n`)
    expect((await refusalOf(malformed, { STORE_HOST: "192.0.2.21", HOST: "192.0.2.22" }))?.message).toBe(
      `${path.join(malformed, "targets/records-store/a.toml")}: address: the \${ at offset 0 opens neither \${VAR} nor \${VAR:-default}; ` +
        `$\${ writes a literal \${`
    )
  })

  it("holds out a lane whose part refers to an unset or empty variable, naming the file, the key and the variable, and loads the others", async () => {
    const dir = workspace({
      "lanes/served.toml": REAL("served", `[parts]\nrecords-store = "a"`),
      "lanes/off-path.toml": REAL("none"),
      "targets/records-store/a.toml": `address = "192.0.2.20:\${STORE_PORT}"\n`
    })
    for (const env of [{}, { STORE_PORT: "" }] as ReadonlyArray<Readonly<Record<string, string>>>) {
      const read = await lanesOf(dir, env)
      expect(read.lanes.map((lane) => lane.id)).toEqual(["off-path"])
      expect(read.unloaded.map((lane) => [lane.id, lane.file, lane.refusal.message])).toEqual([
        ["served", path.join(dir, "lanes/served.toml"), `${path.join(dir, "targets/records-store/a.toml")}: address: \${STORE_PORT} is unset or empty`]
      ])
    }
    expect((await lanesOf(dir, { STORE_PORT: "6379" })).lanes.map((lane) => lane.id)).toEqual(["off-path", "served"])
    const alsoMissing = workspace({
      "lanes/served.toml": REAL("served", `[parts]\nrecords-store = "a"\nworker-pool = "none"`),
      "lanes/off-path.toml": REAL("none"),
      "targets/records-store/a.toml": `address = "192.0.2.20:\${STORE_PORT}"\n`
    })
    expect((await refusalOf(alsoMissing))?.reason).toBe(`parts.worker-pool: no part file ${path.join(alsoMissing, "targets/worker-pool/none.toml")}`)
  })

  it("refuses a part kind the path has no schema for, and a part file that is not there", async () => {
    const unknownKind = workspace({ "lanes/served.toml": REAL("served", `[parts]\nqueue = "a"`) })
    expect((await refusalOf(unknownKind))?.message).toBe(
      `${path.join(unknownKind, "lanes/served.toml")}: parts.queue: no part schema queue.schema.json on the path`
    )
    const missing = workspace({ "lanes/served.toml": REAL("served", `[parts]\nrecords-store = "c"`) })
    expect((await refusalOf(missing))?.reason).toBe(`parts.records-store: no part file ${path.join(missing, "targets/records-store/c.toml")}`)
  })

  it("refuses a binding to an operation the path does not define, or whose parts the lane lacks", async () => {
    const undefinedOne = workspace({ "lanes/served.toml": REAL("served", `[operations]\nrestart = "reboot"`) })
    expect((await refusalOf(undefinedOne))?.reason).toBe("operations.restart: names reboot, which no operation of the path defines")
    const lacking = workspace({ "lanes/served.toml": REAL("served", `[operations]\nrestart = "restart-worker"`) })
    expect((await refusalOf(lacking))?.files).toEqual([
      path.join(lacking, "lanes/served.toml"),
      path.join(lacking, "operations/restart-worker/operation.toml")
    ])
  })

  it("refuses a lane file that breaks lane.v1, naming the dotted key", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    expect(await reasonOf(REAL("served", `colour = "blue"`))).toBe("colour: not a key of this file")
    expect(await reasonOf(REAL("served").replace(`caller_side = "192.0.2.10:5060"`, `caller_side = "192.0.2.10"`)))
      .toMatch(/^target\.chain\[0\]\.caller_side: /)
    expect(await reasonOf(`schema = "lane.v1"\nclock = "real"\n`)).toBe("sip: a real lane states its SIP target")
    expect(await reasonOf(REAL("served").replace(`clock = "real"`, `clock = "simulated"`))).toBe(
      "sip: a simulated lane's system runs in process, on no SIP target"
    )
    expect(await reasonOf(REAL("served").replace(`listen = "192.0.2.1:8080"\n`, ""))).toBe(
      "backend.listen: a lane whose backend is served states where the rig listens for it"
    )
    expect(await reasonOf(REAL("none").replace(`mode = "none"\n`, `mode = "none"\nlisten = "192.0.2.1:8080"\n`))).toBe(
      "backend.listen: a lane whose backend is none has no rig on its system's backend path"
    )
    expect(await reasonOf(SIMULATED(`[tags]\nrun = ["slow"]\nexclude = ["slow"]`))).toBe("tags: slow stands in both run and exclude")
    expect(await reasonOf(SIMULATED(`[collectors]\nexclude = "sut-log"`))).toMatch(/^collectors\.exclude: /)
    expect(await reasonOf(SIMULATED().replace("lane.v1", "lane.v2"))).toMatch(/^schema: /)
    expect(await reasonOf(`kind = "legacy"\n[parts]\nrecords-store = "a"\n`)).toBe(
      "schema: the file states none, so it is no lane.v1 file: rewrite it in lane.v1 (ADR-0060 appendix §11)"
    )
  })

  it("refuses a real lane's target that leaves an address unstated, and a simulated one laying out part of its fabric", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    const noTarget = REAL("none").replace(TARGET(), "")
    expect(await reasonOf(noTarget)).toMatch(/^target: a real lane states its target/)
    expect(await reasonOf(REAL("none").replace(`called_side = "192.0.2.10:5060"\n`, ""))).toBe(
      "target.chain[0]: a real lane's element states its caller_side and its called_side"
    )
    expect(await reasonOf(REAL("none").replace(`[target.caller]\nhost = "192.0.2.1"\n`, ""))).toBe(
      "target.caller: a real lane states where its caller endpoints bind"
    )
    expect(await reasonOf(REAL("none", "", `host = "192.0.2.1"\naddresses = ["192.0.2.2:5062"]`))).toBe(
      "target.called: states one of host and addresses"
    )
    expect(await reasonOf(REAL("none", "", `addresses = ["192.0.2.2:5062", "192.0.2.2:5062"]`))).toBe(
      "target.called.addresses: 192.0.2.2:5062 stands twice: each called endpoint binds an address of its own"
    )
    expect(await reasonOf(SIMULATED(`[target.caller]\nhost = "192.0.2.1"\n[[target.chain]]\nname = "b2bua"\nmedia = false\ncall_id = "kept"`)))
      .toBe("target.chain[0]: a simulated lane's element states its caller_side and its called_side")
    expect(await reasonOf(SIMULATED(`[[target.chain]]\nname = "b2bua"\ncaller_side = "192.0.2.10:5060"\nmedia = false\ncall_id = "kept"`)))
      .toBe("target.chain[0]: a simulated lane's element states its caller_side and its called_side")
    expect(await reasonOf(SIMULATED(FABRIC.replace(`[target.called]\naddresses = ["192.0.2.20:5060", "192.0.2.21:5060"]\n`, ""))))
      .toBe("target.called: a simulated lane states where its called endpoints bind")
  })

  it("takes a simulated lane laying out its whole fabric, its fixed called addresses held by any number of cells, and refuses a correlation there", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    expect(await reasonOf(SIMULATED(FABRIC))).toBeUndefined()
    expect(await reasonOf(SIMULATED(`${FABRIC}[pacing.campaign]\nconcurrency = 4\nstarts_per_second = 0\ntiming_tolerance_ms = 20\n`)))
      .toBeUndefined()
    expect(await reasonOf(SIMULATED(`${FABRIC}[correlation]\nstrategy = "to-user"\n`)))
      .toBe("correlation: a simulated lane runs each cell on a fabric of its own, where no other cell's call arrives")
  })

  it("holds fixed called addresses one cell at a time", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    const fixed = `addresses = ["192.0.2.2:5062", "192.0.2.3:5062"]`
    const paced = (concurrency: number) => `\n[pacing.campaign]\nconcurrency = ${concurrency}\nstarts_per_second = 1\ntiming_tolerance_ms = 250\n`
    const ONE_AT_A_TIME =
      "pacing: a lane binding its called endpoints at fixed addresses runs one cell at a time: state [pacing.campaign] concurrency = 1"
    expect(await reasonOf(REAL("none", "", fixed))).toBe(ONE_AT_A_TIME)
    expect(await reasonOf(REAL("none", "", fixed) + paced(2))).toBe(ONE_AT_A_TIME)
    expect(await reasonOf(REAL("none", "", fixed) + paced(1) + "[pacing]\nconcurrency = 4\n")).toBe(ONE_AT_A_TIME)
    expect(await reasonOf(REAL("none", "", fixed) + paced(1))).toBeUndefined()
  })

  it("runs fixed called addresses at the lane's pace where the lane states a correlation, the cells still held to one invocation", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    const fixed = `addresses = ["192.0.2.2:5062", "192.0.2.3:5062"]`
    const paced = `\n[pacing.campaign]\nconcurrency = 8\nstarts_per_second = 4\ntiming_tolerance_ms = 250\n`
    const correlated = (table: string) => REAL("none", "", fixed) + paced + `\n[correlation]\n${table}\n`
    expect(await reasonOf(correlated(`strategy = "ruri-user"`))).toBeUndefined()
    expect(await reasonOf(correlated(`strategy = "ruri-user"`) + "[pacing]\nconcurrency = 8\n")).toBeUndefined()
    expect(await reasonOf(REAL("none", "", fixed) + paced)).toMatch(/^pacing: a lane binding its called endpoints at fixed addresses runs one cell at a time/)
    expect(await reasonOf(correlated(`strategy = "ruri-user"`).replace(`lifecycle = "standing"\n`, `lifecycle = "standing"\nexclusive = false\n`)))
      .toMatch(/^sip\.exclusive: /)
  })

  it("loads the smallest lane stating a correlation, the one ADR-0060's appendix §11 quotes", async () => {
    const smallest = [
      `schema = "lane.v1"`,
      `clock = "real"`,
      `[sip]`,
      `lifecycle = "standing"`,
      `[[target.chain]]`,
      `name = "b2bua"`,
      `caller_side = "192.0.2.10:5060"`,
      `called_side = "192.0.2.10:5060"`,
      `media = false`,
      `call_id = "replaced"`,
      `[target.caller]`,
      `host = "192.0.2.1"`,
      `[target.called]`,
      `addresses = ["192.0.2.2:5062"]`,
      `[backend]`,
      `mode = "none"`,
      `[backend.http_budget]`,
      `new_call_ms = 2000`,
      `follow_up_ms = 2000`,
      `transit_ms = 1`,
      `[correlation]`,
      `strategy = "ruri-user"`
    ].join("\n") + "\n"
    expect((await refusalOf(workspace({ "lanes/one.toml": smallest })))?.reason).toBeUndefined()
  })

  it("reads a lane's correlation as the multiplexer names its strategies, refusing a part its strategy does not read, naming the field", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    const paced = `\n[pacing.campaign]\nconcurrency = 8\nstarts_per_second = 4\ntiming_tolerance_ms = 250\n`
    const on = (table: string, called = `addresses = ["192.0.2.2:5062"]`) => REAL("none", "", called) + paced + `\n[correlation]\n${table}\n`
    expect(await reasonOf(on(`strategy = "header"\nname = "X-Case"\ntemplate = "id=\${token}"\nwindow_ms = 2000`))).toBeUndefined()
    expect(await reasonOf(on(`strategy = "call-id"\nextract = "^b2b-(.+)$"`))).toBeUndefined()
    expect(await reasonOf(on(`strategy = "from-user"\nextract = "^([0-9]+)"`))).toBeUndefined()
    expect(await reasonOf(on(`strategy = "to-user"`))).toBeUndefined()
    expect(await reasonOf(on(`strategy = "ruri-user"`, `host = "192.0.2.2"`))).toBe(
      "correlation: tells apart the cells sharing a lane's fixed called addresses: state target.called.addresses, or no correlation"
    )
    expect(await reasonOf(on(`strategy = "dialled"`))).toMatch(/^correlation\.strategy: /)
    expect(await reasonOf(on(`strategy = "header"`))).toBe("correlation.name: the header's name, stated with strategy header alone")
    expect(await reasonOf(on(`strategy = "ruri-user"\nname = "X-Case"`))).toBe("correlation.name: the header's name, stated with strategy header alone")
    expect(await reasonOf(on(`strategy = "to-user"\ntemplate = "\${token}"`))).toBe(
      "correlation.template: shapes a header's value, stated with strategy header alone"
    )
    expect(await reasonOf(on(`strategy = "header"\nname = "X-Case"\ntemplate = "id"`))).toBe("correlation.template: holds the key's place, ${token}")
    expect(await reasonOf(on(`strategy = "call-id"`))).toMatch(/^correlation\.extract: strategy call-id reads the key/)
    expect(await reasonOf(on(`strategy = "to-user"\nextract = "(.+)"`))).toBe("correlation.extract: strategy to-user reads the whole To user")
    expect(await reasonOf(on(`strategy = "ruri-user"\nwindow_ms = 32001`))).toBe(
      "correlation.window_ms: at most 32000, 64·T1, when a retransmitting peer gives up"
    )
    expect(await reasonOf(on(`strategy = "ruri-user"\nwindow_ms = 32000`))).toBeUndefined()
    expect(await reasonOf(on(`strategy = "ruri-user"\nlength = 3`))).toBe("correlation.length: not a key of this file")
  })

  it("refuses a fixed called address no endpoint binds for the target to dial, and an invocation sharing it, naming the field", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    const paced = `\n[pacing.campaign]\nconcurrency = 1\nstarts_per_second = 1\ntiming_tolerance_ms = 250\n`
    const at = (address: string, extra = "") => REAL("none", extra, `addresses = ["${address}"]`) + paced
    expect(await reasonOf(at("192.0.2.2:0"))).toBe(
      "target.called.addresses: 192.0.2.2:0 names port 0: a fixed called address names the port its endpoint binds"
    )
    expect(await reasonOf(at("192.0.2.2:65536"))).toBe("target.called.addresses[0]: a port of at most 65535")
    expect(await reasonOf(at("192.0.2.2:65535"))).toBeUndefined()
    expect(await reasonOf(at("0.0.0.0:5062"))).toBe(
      "target.called.addresses: 0.0.0.0:5062 is unspecified: a fixed called address names the one host its endpoint binds and the target dials"
    )
    expect(await reasonOf(at("[::]:5062"))).toMatch(/^target\.called\.addresses: \[::\]:5062 is unspecified: /)
    expect(await reasonOf(at("192.0.2.10:5060"))).toBe(
      "target.called.addresses: 192.0.2.10:5060 is target.chain[0].caller_side: a called endpoint binds an address apart from the target's"
    )
    expect(await reasonOf(at("192.0.2.2:5062").replace(`lifecycle = "standing"\n`, `lifecycle = "standing"\nexclusive = false\n`))).toBe(
      "sip.exclusive: a lane binding its called endpoints at fixed addresses is driven by one invocation at a time: state none, or true"
    )
    expect(await reasonOf(at("192.0.2.2:5062").replace(`lifecycle = "standing"\n`, `lifecycle = "standing"\nexclusive = true\n`))).toBeUndefined()
    expect(await reasonOf(REAL("none", "", `host = "192.0.2.1"`).replace(`lifecycle = "standing"\n`, `lifecycle = "standing"\nexclusive = false\n`)))
      .toBeUndefined()
  })

  it("reads whether a standing lane's system is probed, and refuses the key on a managed lane", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    const stating = (lifecycle: string, probe: string) =>
      REAL("none").replace(`lifecycle = "standing"\n`, `lifecycle = "${lifecycle}"\nprobe = ${probe}\n`)
    const { lanes } = await lanesOf(workspace({ "lanes/one.toml": stating("standing", "false") }))
    expect(lanes.map((lane) => [lane.id, lane.lane.sip?.probe])).toEqual([["one", false]])
    expect(await reasonOf(stating("standing", "true"))).toBeUndefined()
    for (const probe of ["false", "true"]) {
      expect(await reasonOf(stating("managed", probe))).toBe(
        "sip.probe: the base stands a managed lane's system itself: only a standing lane states whether it is probed"
      )
    }
    expect(await reasonOf(stating("standing", `"no"`))).toMatch(/^sip\.probe: /)
  })

  it("refuses a port over 65535 wherever a lane names a socket address", async () => {
    const reasonOf = async (text: string) => (await refusalOf(workspace({ "lanes/one.toml": text })))?.reason
    expect(await reasonOf(REAL("none").replace(`caller_side = "192.0.2.10:5060"`, `caller_side = "192.0.2.10:70000"`))).toBe(
      "target.chain[0].caller_side: a port of at most 65535"
    )
  })

  it("reads a chain of several elements, whose run the runner refuses", async () => {
    const second = `[[target.chain]]\nname = "proxy"\ncaller_side = "192.0.2.11:5060"\ncalled_side = "192.0.2.11:5060"\nmedia = true\ncall_id = "kept"\n`
    const dir = workspace({ "lanes/two.toml": REAL("none").replace("[target.caller]", `${second}[target.caller]`) })
    const result = await loaded(dir)
    expect(Result.isSuccess(result) ? result.success.lanes[0]!.lane.target!.chain.map((element) => element.name) : result.failure)
      .toEqual(["b2bua", "proxy"])
  })

  it("refuses a lane file stating its addresses in [sip], naming where they go, and tells that form from the others", async () => {
    const old = REAL("none").replace(TARGET(), "").replace(`lifecycle = "standing"\n`, `lifecycle = "standing"\ningress = "192.0.2.10:5060"\nendpoint_host = "192.0.2.1"\n`)
    expect((await refusalOf(workspace({ "lanes/one.toml": old })))?.reason).toBe(Lane.OLD_SIP)
    expect(Lane.statesOldSip(old)).toBe(true)
    expect(Lane.statesOldSip(REAL("none"))).toBe(false)
    expect(Lane.statesOldSip(SIMULATED())).toBe(false)
    expect(Lane.statesOldSip(`kind = "legacy\n`)).toBe(false)
  })

  it("tells a TOML file stating no schema from one of another schema and from no TOML", () => {
    expect(Lane.statesNoSchema(`kind = "legacy"\n[parts]\nrecords-store = "a"\n`)).toBe(true)
    expect(Lane.statesNoSchema(SIMULATED())).toBe(false)
    expect(Lane.statesNoSchema(SIMULATED().replace("lane.v1", "lane.v2"))).toBe(false)
    expect(Lane.statesNoSchema(`kind = "legacy\n`)).toBe(false)
  })

  it("refuses a lane id that is not a name", async () => {
    const dir = workspace({ "lanes/Lab_A.toml": SIMULATED() })
    expect((await refusalOf(dir))?.reason).toBe("a lane id is lower-case letters, digits and dashes")
  })
})

describe("the checks a lane does not make", () => {
  const declaring = (table: string) => workspace({ ...RECORDS_COLLECTOR, "lanes/one.toml": SIMULATED(`[not_checked]\n${table}`) })

  it("are each line a collector or an in-process gate answers, with its reason", async () => {
    const dir = declaring(`records = "no record source on this lane"\ncleanup = "no contexts view"`)
    const result = await loaded(dir, {}, ["cleanup"])
    if (Result.isFailure(result)) throw new Error(result.failure.message)
    expect([...Lanes.notCheckedOf(result.success.lanes[0]!)]).toEqual([
      ["records", "no record source on this lane"],
      ["cleanup", "no contexts view"]
    ])
    const plain = await lanesOf(workspace({ "lanes/one.toml": SIMULATED() }))
    expect(Lanes.notCheckedOf(plain.lanes[0]!).size).toBe(0)
  })

  it("refuse the call, the audit, a name nothing of the rig answers and an empty reason, naming the file and the key", async () => {
    const reasonOf = async (table: string, inProcess: ReadonlyArray<string> = []) => {
      const dir = declaring(table)
      const result = await loaded(dir, {}, inProcess)
      if (Result.isSuccess(result)) return undefined
      expect(result.failure.files).toEqual([path.join(dir, "lanes/one.toml")])
      return result.failure.reason
    }
    expect(await reasonOf(`call = "no interpreter"`)).toBe("not_checked.call: every lane checks call")
    expect(await reasonOf(`rfc-audit = "no wire"`)).toBe("not_checked.rfc-audit: every lane checks rfc-audit")
    expect(await reasonOf(`recods = "a typo"`)).toBe("not_checked.recods: no collector, judge or in-process gate of the rig answers recods")
    expect(await reasonOf(`cleanup = "no contexts view"`)).toMatch(/^not_checked\.cleanup: no collector/)
    expect(await reasonOf(`records = ""`)).toMatch(/^not_checked\.records: /)
  })
})

describe("the parts the lanes of one job share", () => {
  const job = async (files: Readonly<Record<string, Entry>>) => {
    const { rig, lanes } = await lanesOf(workspace({
      "targets/records-store/a.toml": STORE_A,
      "targets/records-store/b.toml": `address = "192.0.2.21:6379"\n`,
      "targets/worker-pool/small.toml": `size = 2\n`,
      "targets/worker-pool/large.toml": `size = 8\n`,
      ...files
    }))
    return { rig, lanes, shared: Lanes.sharedOf(rig, lanes) }
  }

  it("refuses two lanes naming two files of a shared kind, naming the lanes", async () => {
    const { lanes, shared } = await job({
      "lanes/one.toml": REAL("served", `[parts]\nrecords-store = "a"`),
      "lanes/two.toml": REAL("proxied", `[parts]\nrecords-store = "b"`)
    })
    expect(Result.isFailure(shared) && shared.failure.files).toEqual(lanes.map((lane) => lane.file))
    expect(Result.isFailure(shared) && shared.failure.reason).toBe("the lanes of one job name one records-store part: one names a, two names b")
  })

  it("refuses a lane naming none where another names one", async () => {
    const { shared } = await job({ "lanes/one.toml": REAL("served", `[parts]\nrecords-store = "a"`), "lanes/two.toml": SIMULATED() })
    expect(Result.isFailure(shared) && shared.failure.reason).toBe(
      "the lanes of one job name one records-store part: one names a, two names no records-store part"
    )
  })

  it("refuses a lane naming no part where another names a part file called none", async () => {
    const { shared } = await job({
      "targets/records-store/none.toml": STORE_A,
      "lanes/one.toml": REAL("served", `[parts]\nrecords-store = "none"`),
      "lanes/two.toml": SIMULATED()
    })
    expect(Result.isFailure(shared) && shared.failure.reason).toBe(
      "the lanes of one job name one records-store part: one names none, two names no records-store part"
    )
  })

  it("holds one file of a shared kind, and different files of a kind not shared", async () => {
    const { shared } = await job({
      "lanes/one.toml": REAL("served", `[parts]\nrecords-store = "a"\nworker-pool = "small"`),
      "lanes/two.toml": SIMULATED(`[parts]\nrecords-store = "a"\nworker-pool = "large"`)
    })
    expect(Result.isSuccess(shared) && [...shared.success].map(([kind, part]) => [kind, part?.name])).toEqual([["records-store", "a"]])
  })

  it("state each lane's name per shared kind, a lane naming none apart from one naming a file called none", async () => {
    const { rig, lanes } = await job({
      "targets/records-store/none.toml": STORE_A,
      "lanes/one.toml": REAL("served", `[parts]\nrecords-store = "none"\nworker-pool = "small"`),
      "lanes/two.toml": SIMULATED(`[parts]\nworker-pool = "large"`)
    })
    expect(lanes.map((lane) => Lanes.sharedNamesOf(rig, lane))).toEqual([[["records-store", "none"]], [["records-store", undefined]]])
  })
})

describe("a part schema the base reads", () => {
  it("refuses an x-siprig the base does not read, and a root that is no object schema", async () => {
    const annotated = root({ "parts/records-store.schema.json": JSON.stringify({ type: "object", "x-siprig": { shared: "yes" } }) })
    const refusal = await run(RigPath.load({ workspace: annotated }))
    expect(Result.isFailure(refusal) && refusal.failure.message).toBe(
      `${path.join(annotated, "parts/records-store.schema.json")}: x-siprig.shared: Expected boolean`
    )
    const scalar = root({ "parts/records-store.schema.json": JSON.stringify({ type: "string" }) })
    const second = await run(RigPath.load({ workspace: scalar }))
    expect(Result.isFailure(second) && second.failure.reason).toBe(`type: a part schema's root is "object"`)
  })

  const reasonOf = async (schema: Readonly<Record<string, unknown>>) => {
    const loaded = await run(RigPath.load({ workspace: root({ "parts/records-store.schema.json": JSON.stringify(schema) }) }))
    return Result.isFailure(loaded) ? loaded.failure.reason : undefined
  }

  it("refuses a capability the base derives itself, so no part grants a lane one", async () => {
    expect(await reasonOf({ type: "object", "x-siprig": { capabilities: { "scripted-routing": {} } } })).toBe(
      "x-siprig.capabilities.scripted-routing: the base derives scripted-routing itself, no part gives it"
    )
    expect(await reasonOf({ type: "object", "x-siprig": { capabilities: { "operation:restart-worker": {} } } })).toBe(
      "x-siprig.capabilities.operation:restart-worker: a capability is lower-case letters, digits and dashes"
    )
  })

  it.each([
    [{ type: "object", if: { required: ["a"] }, then: { required: ["b"] } }, "/if"],
    [{ type: "object", dependentRequired: { a: ["b"] } }, "/dependentRequired"],
    [{ type: "object", properties: { a: { type: "string", format: "email" } } }, "/properties/a/format"],
    [{ type: "object", properties: { "a/b": { not: { type: "null" } } } }, "/properties/a~1b/not"],
    [{ type: "object", properties: { a: { anyOf: [{ type: "string" }, { contains: { type: "string" } }] } } }, "/properties/a/anyOf/1/contains"]
  ])("refuses a keyword the rig does not read, naming its JSON Pointer (%j)", async (schema, pointer) => {
    expect(await reasonOf(schema)).toBe(`${pointer}: a keyword the rig does not read`)
  })

  it.each([
    [{ type: "object", properties: { c: { type: "array", items: [{ type: "string" }] } } }, "/properties/c/items: a subschema is an object or a boolean"],
    [{ type: "object", additionalProperties: "no" }, "/additionalProperties: a subschema is an object or a boolean"],
    [{ type: "object", allOf: { type: "object" } }, "/allOf: allOf is a list of subschemas"],
    [{ type: "object", properties: { a: { anyOf: [1] } } }, "/properties/a/anyOf/0: a subschema is an object or a boolean"],
    [{ type: "object", properties: [{ type: "string" }] }, "/properties: properties maps names to subschemas"]
  ])("refuses a keyword stating subschemas in a shape it does not take, naming its JSON Pointer (%j)", async (schema, reason) => {
    expect(await reasonOf(schema)).toBe(reason)
  })

  const TYPES = "one of array, boolean, integer, null, number, object, string, or a non-empty list of distinct ones"
  it.each([
    ["type", "integr", TYPES],
    ["type", ["string", "string"], TYPES],
    ["type", [], TYPES],
    ["enum", "a", "a list"],
    ["$ref", 1, "a string"],
    ["required", "v", "a list of distinct strings"],
    ["required", [1], "a list of distinct strings"],
    ["minLength", "3", "a non-negative integer"],
    ["maxLength", -1, "a non-negative integer"],
    ["pattern", 3, "a string"],
    ["minimum", true, "a number"],
    ["maximum", "10", "a number"],
    ["exclusiveMinimum", true, "a number"],
    ["exclusiveMaximum", "1", "a number"],
    ["multipleOf", 0, "a number above 0"],
    ["minProperties", 1.5, "a non-negative integer"],
    ["maxProperties", "1", "a non-negative integer"],
    ["minItems", null, "a non-negative integer"],
    ["maxItems", "2", "a non-negative integer"],
    ["uniqueItems", "yes", "a boolean"]
  ])("refuses %s whose value is %j, naming its JSON Pointer", async (keyword, value, is) => {
    expect(await reasonOf({ type: "object", properties: { v: { [keyword]: value } } })).toBe(`/properties/v/${keyword}: ${keyword} is ${is}`)
  })

  it("reads every keyword it checks a part by", async () => {
    expect(await reasonOf({
      $schema: "https://json-schema.org/draft/2020-12/schema",
      title: "every keyword",
      type: "object",
      additionalProperties: false,
      required: ["a"],
      minProperties: 1,
      maxProperties: 9,
      propertyNames: { pattern: "^[a-z]+$" },
      $defs: { port: { type: "integer", minimum: 1, maximum: 65535, multipleOf: 1 } },
      properties: {
        a: { $ref: "#/$defs/port" },
        b: { type: "string", minLength: 1, maxLength: 9, description: "b" },
        c: { type: "array", items: { enum: ["x", "y"] }, minItems: 1, maxItems: 2, uniqueItems: true },
        d: { allOf: [{ type: "number", exclusiveMinimum: 0 }, { exclusiveMaximum: 9 }] },
        e: { oneOf: [{ const: 1 }, { type: "boolean", default: false }] },
        f: { type: "array", prefixItems: [{ type: "string" }] },
        g: { type: "object", patternProperties: { "^x-": { type: "string" } } }
      }
    })).toBeUndefined()
  })
})

/** The refusal of a lane naming a part whose `v` is `value`, under a schema whose `v` is `property`. */
const partRefusal = async (property: Readonly<Record<string, unknown>>, value: string) => {
  const schema = { type: "object", $defs: { int: { type: "integer" } }, properties: { v: property } }
  const dir = root({
    "parts/records-store.schema.json": JSON.stringify(schema),
    "lanes/served.toml": REAL("served", `[parts]\nrecords-store = "a"`),
    "targets/records-store/a.toml": `v = ${value}\n`
  })
  return (await refusalOf(dir))?.message
}

describe("a part file under each keyword the rig reads", () => {
  it.each([
    ["type", { type: "integer" }, "1", `"1"`],
    ["const", { const: 1 }, "1", "2"],
    ["enum", { enum: ["x"] }, `"x"`, `"y"`],
    ["$ref", { $ref: "#/$defs/int" }, "1", `"1"`],
    ["required", { type: "object", required: ["a"] }, "{ a = 1 }", "{ b = 1 }"],
    ["minLength", { type: "string", minLength: 2 }, `"ab"`, `"a"`],
    ["maxLength", { type: "string", maxLength: 1 }, `"a"`, `"ab"`],
    ["pattern", { type: "string", pattern: "^a" }, `"ab"`, `"ba"`],
    ["minimum", { minimum: 1 }, "1", "0"],
    ["maximum", { maximum: 1 }, "1", "2"],
    ["exclusiveMinimum", { exclusiveMinimum: 1 }, "2", "1"],
    ["exclusiveMaximum", { exclusiveMaximum: 1 }, "0", "1"],
    ["multipleOf", { multipleOf: 2 }, "4", "3"],
    ["minProperties", { type: "object", minProperties: 1 }, "{ a = 1 }", "{}"],
    ["maxProperties", { type: "object", maxProperties: 1 }, "{ a = 1 }", "{ a = 1, b = 2 }"],
    ["minItems", { type: "array", minItems: 1 }, "[1]", "[]"],
    ["maxItems", { type: "array", maxItems: 1 }, "[1]", "[1, 2]"],
    ["uniqueItems", { type: "array", uniqueItems: true }, "[1, 2]", "[1, 1]"],
    ["additionalProperties", { type: "object", properties: { a: {} }, additionalProperties: false }, "{ a = 1 }", "{ b = 1 }"],
    ["propertyNames", { type: "object", propertyNames: { pattern: "^a" } }, "{ a = 1 }", "{ b = 1 }"],
    ["items", { type: "array", items: { type: "integer" } }, "[1]", `["x"]`],
    ["prefixItems", { type: "array", prefixItems: [{ type: "integer" }] }, "[1]", `["x"]`],
    ["allOf", { allOf: [{ type: "integer" }, { minimum: 1 }] }, "1", "0"],
    ["anyOf", { anyOf: [{ type: "integer" }, { type: "boolean" }] }, "1", `"x"`],
    ["oneOf", { oneOf: [{ type: "integer" }, { minimum: 0 }] }, "-1", "1"],
    ["properties", { type: "object", properties: { a: { type: "integer" } } }, "{ a = 1 }", `{ a = "x" }`],
    ["patternProperties", { type: "object", patternProperties: { "^x": { type: "integer" } } }, "{ xa = 1 }", `{ xa = "s" }`]
  ])("%s: a value it admits loads, one it refuses refuses the lane naming the file", async (_, property, admitted, refused) => {
    expect(await partRefusal(property, admitted)).toBeUndefined()
    expect(await partRefusal(property, refused)).toMatch(/targets\/records-store\/a\.toml: v/)
  })
})
