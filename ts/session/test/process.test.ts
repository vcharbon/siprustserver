/** Sessions as real detached processes: found again, stopped, blocked, ended. */
import { NodeServices } from "@effect/platform-node"
import { Liveness } from "@sip/toolchain/liveness"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import type * as FileSystem from "effect/FileSystem"
import type * as Scope from "effect/Scope"
import type * as ChildProcessSpawner from "effect/unstable/process/ChildProcessSpawner"
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"
import { type OpenOptions, SessionClient } from "../src/session-client.ts"
import { SessionDirectory } from "../src/session-directory.ts"

/** Bounds no loaded box passes, for what the test expects an answer of. */
const ROOMY = { answers: "2 minutes", stops: "2 minutes" } as const

type Services = FileSystem.FileSystem | ChildProcessSpawner.ChildProcessSpawner | Scope.Scope

/** Runs `test` over a root of its own; every session left there is killed. */
const underRoot = <A, E>(test: (root: string) => Effect.Effect<A, E, Services>): Promise<A> =>
  Effect.gen(function*() {
    const root = yield* Effect.acquireRelease(
      Effect.sync(() => fs.mkdtempSync(path.join(os.tmpdir(), "session-"))),
      (dir) =>
        Effect.gen(function*() {
          for (const record of yield* SessionClient.list(dir)) {
            if (yield* SessionDirectory.alive(record)) process.kill(record.pid, "SIGKILL")
          }
          fs.rmSync(dir, { recursive: true, force: true })
        })
    )
    return yield* test(root)
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

const open = (root: string, options: Partial<OpenOptions> = {}) => SessionClient.open(root, { workspace: root, ...options })

/** Whether the process `pid` runs: one that ended and is not reaped does not. */
const runs = (pid: number) => Effect.map(Liveness.ticksOf(pid), (ticks) => ticks !== undefined)

const endIfRunning = (pid: number): void => {
  try {
    process.kill(pid, "SIGKILL")
  } catch {
    return
  }
}

const ask = (root: string, id: string, code: string, wait = 50) => SessionClient.evaluate(root, id, code, { wait, answers: "2 minutes" })

it("keeps its variables when the process that opened it dies, and serves another client", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const opener = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), fileURLToPath(new URL("./fixtures/opener.ts", import.meta.url)), root], { encoding: "utf8" })
      expect(opener.stdout, opener.stderr).toMatch(/^s-[0-9a-f]{4}\n$/)
      const id = opener.stdout.trim()
      expect(yield* ask(root, id, "[kept, output(\"r1\")]")).toEqual({
        _tag: "Done",
        session: id,
        printed: "",
        value: "[ 'by the opener', 'printed\\n' ]",
        names: []
      })
      const [record] = yield* SessionClient.list(root)
      expect(record).toMatchObject({ id, lanes: [], lastCall: { code: "[kept, output(\"r1\")]" } })
      expect(yield* SessionClient.stop(root, id, id, ROOMY)).toMatchObject({ said: `${id} is closed`, sessionEnded: true })
      expect(yield* Effect.flip(ask(root, id, "kept"))).toMatchObject({
        _tag: "SessionEnded",
        detail: expect.stringMatching(/closed at .* \(stopped\)\. Its last call came at .*kept, output/)
      })
      expect(yield* Effect.flip(ask(root, "s-none", "1"))).toMatchObject({ _tag: "SessionUnknown" })
    })
  ))

it("runs two calls at once, one goes on when its client leaves, and a client stops another", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root, { modules: [fileURLToPath(new URL("./fixtures/gates.ts", import.meta.url))] })
      const left = yield* SessionClient.evaluate(root, id, "const heard = yield* Effect.as(pass(\"a\"), 7)", { wait: 50, answers: "2 minutes" }).pipe(Effect.forkChild)
      const held = Effect.map(ask(root, id, "calls().find((call) => call.progress === \"at gate a\")?.id"), (answer) => (answer._tag === "Done" ? answer.value : ""))
      let call = yield* held
      while (!call.startsWith("r")) {
        expect(left.pollUnsafe()).toBeUndefined()
        call = yield* held
      }
      yield* Fiber.interrupt(left)
      yield* ask(root, id, `yield* open("a")\nyield* wait("${call}", { seconds: 300 })`)
      expect(yield* ask(root, id, "heard")).toMatchObject({ _tag: "Done", value: "7" })
      const goingOn = yield* ask(root, id, "const part = 1\nyield* pass(\"b\")", 0)
      const target = goingOn._tag === "Running" ? goingOn.id : goingOn._tag
      expect(yield* SessionClient.stop(root, id, target, ROOMY)).toEqual({ session: id, target, said: `${target} is stopped`, names: ["part"], sessionEnded: false })
      expect(yield* Effect.flip(SessionClient.stop(root, id, "r99", ROOMY))).toMatchObject({ _tag: "NothingToStop" })
    })
  ))

it("loads the workspace's files as its process runs them, again once they changed", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root)
      const write = (name: string, text: string) => fs.writeFileSync(path.join(root, name), text)
      const legs = (count: number) => `import { Effect } from "effect"\nexport enum Side { Caller, Called }\nexport const legs = Effect.succeed(${count})\n`
      write("legs.ts", legs(2))
      write("helper.ts", `import { Effect } from "effect"\nimport { legs, Side } from "./legs.js"\ninterface Erased {\n  readonly lines: 3\n}\nexport const both = Effect.map(legs, (count) => [count, Side.Called])\nexport const broken = () => {\n  throw new Error("no leg")\n}\n`)
      const load = "import { both, broken } from \"./helper.ts\"\nyield* both"
      expect(yield* ask(root, id, load)).toMatchObject({ _tag: "Done", value: "[ 2, 1 ]" })
      write("legs.ts", legs(3))
      expect(yield* ask(root, id, load)).toMatchObject({ _tag: "Done", value: "[ 3, 1 ]" })
      expect(yield* ask(root, id, "broken()")).toMatchObject({ _tag: "Failed", error: { message: "no leg\n  at broken (helper.ts:8:9)\n  at r3:1:7" } })
    })
  ))

it("survives an error no call sees, and tells it", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root)
      const thrown = "const kept = 1\nyield* Effect.callback<void>((resume) => { setTimeout(() => { setTimeout(() => resume(Effect.void), 0); throw new Error(\"adrift\") }, 0) })"
      expect(yield* ask(root, id, thrown)).toMatchObject({ _tag: "Done", printed: expect.stringContaining("adrift") })
      expect(yield* ask(root, id, "kept")).toMatchObject({ value: "1" })
    })
  ))

it("ends the processes its code started when it is told to end, but not one that leads its own group", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const record = yield* open(root)
      const started = yield* ask(root, record.id, `import { spawn } from "node:child_process"
const left = [false, true].map((detached) => spawn("bash", ["-c", "trap '' TERM; exec sleep 987"], { detached, stdio: "ignore" }).pid!)
left.join(" ")`)
      const [child, detached] = (started._tag === "Done" ? started.value : started._tag).split(" ").map(Number)
      yield* Effect.addFinalizer(() => Effect.sync(() => [child!, detached!].forEach(endIfRunning)))
      process.kill(record.pid, "SIGTERM")
      while (yield* SessionDirectory.alive(record)) yield* Effect.sleep("20 millis")
      expect([yield* runs(child!), yield* runs(detached!)]).toEqual([false, true])
    })
  ))

it("runs a call when its record cannot be written, and says so in its log", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root)
      const directory = SessionDirectory.directoryOf(root, id)
      fs.mkdirSync(path.join(directory, "session.json.tmp"))
      expect(yield* ask(root, id, "2 + 2")).toMatchObject({ _tag: "Done", value: "4", printed: "" })
      while (!fs.readFileSync(path.join(directory, "log"), "utf8").includes("session.json")) yield* Effect.sleep("20 millis")
    })
  ))

it("kills a session blocked in a synchronous loop with what it started, and says its variables are lost", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root)
      const marker = path.join(root, "looping")
      const loop = `import { spawn } from "node:child_process"
import * as fs from "node:fs"
const { pid } = spawn("bash", ["-c", "trap '' TERM; exec sleep 987"], { stdio: "ignore" })
fs.writeFileSync(${JSON.stringify(`${marker}.tmp`)}, String(pid))
fs.renameSync(${JSON.stringify(`${marker}.tmp`)}, ${JSON.stringify(marker)})
while (true) {}`
      const blocked = yield* Effect.forkChild(Effect.flip(SessionClient.evaluate(root, id, loop, { wait: 50, answers: "2 minutes" })))
      while (!fs.existsSync(marker)) yield* Effect.sleep("20 millis")
      const child = Number(fs.readFileSync(marker, "utf8"))
      yield* Effect.addFinalizer(() => Effect.sync(() => endIfRunning(child)))
      expect(yield* Effect.flip(SessionClient.evaluate(root, id, "1", { wait: 0, answers: "200 millis" }))).toMatchObject({
        _tag: "SessionBlocked",
        next: expect.stringContaining(id)
      })
      expect(yield* SessionClient.stop(root, id, "r1", { answers: "200 millis", stops: "2 minutes" })).toMatchObject({
        target: "r1",
        said: expect.stringContaining("its variables are lost"),
        sessionEnded: true
      })
      expect(yield* runs(child)).toBe(false)
      expect(yield* Fiber.join(blocked)).toMatchObject({ _tag: "SessionEnded" })
      expect(yield* Effect.flip(ask(root, id, "1"))).toMatchObject({ _tag: "SessionEnded", detail: expect.stringContaining("its process died") })
    })
  ))

it("closes once idle, and a new session removes the ones that ended, or did not open, more than 7 days ago", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root, { idle: "10 millis" })
      const directory = SessionDirectory.directoryOf(root, id)
      const closed = Effect.gen(function*() {
        for (;;) {
          const record = yield* SessionDirectory.recorded(directory)
          if (record?.closed !== undefined && !(yield* SessionDirectory.alive(record))) return record
          yield* Effect.sleep("20 millis")
        }
      })
      const record = yield* closed
      expect(record.closed!.why).toContain("no call for")
      yield* open(root)
      expect(fs.existsSync(directory)).toBe(true)
      const longAgo = new Date(Date.now() - 8 * 24 * 3_600_000).toISOString()
      yield* SessionDirectory.write(directory, { ...record, closed: { ...record.closed!, at: longAgo } })
      const unopened = SessionDirectory.directoryOf(root, "s-0000")
      fs.mkdirSync(unopened)
      fs.writeFileSync(path.join(unopened, "started"), `${longAgo}\n`)
      yield* open(root)
      expect([directory, unopened].map((one) => fs.existsSync(one))).toEqual([false, false])
    })
  ))

it("gives its modules the options it was opened with", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const modules = [fileURLToPath(new URL("./fixtures/gates.ts", import.meta.url))]
      const { id } = yield* open(root, { modules, options: { laneIdle: "5 minutes" } })
      expect(yield* ask(root, id, "[option(\"laneIdle\"), option(\"other\")]")).toMatchObject({ _tag: "Done", value: "[ '5 minutes', undefined ]" })
    })
  ))

it("finds a session again by the id it was opened under, its socket elsewhere where its directory is too deep for one", () =>
  underRoot((dir) =>
    Effect.gen(function*() {
      const root = path.join(dir, "deep".repeat(30))
      fs.mkdirSync(root)
      const standing = SessionClient.standing(root, "s-named", { workspace: dir })
      const opened = yield* standing
      yield* Effect.addFinalizer(() => Effect.sync(() => endIfRunning(opened.pid)))
      yield* ask(root, "s-named", "const kept = 1")
      expect((yield* standing).pid).toBe(opened.pid)
      expect(yield* ask(root, "s-named", "kept")).toMatchObject({ _tag: "Done", value: "1" })
      process.kill(opened.pid, "SIGKILL")
      while (yield* SessionDirectory.alive(opened)) yield* Effect.sleep("20 millis")
      const again = yield* standing
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          endIfRunning(again.pid)
          fs.rmSync(SessionDirectory.socketOf(SessionDirectory.directoryOf(root, "s-named")), { force: true })
        })
      )
      expect(yield* ask(root, "s-named", "calls().length")).toMatchObject({ _tag: "Done", value: "1" })
    })
  ))

it("says why a session did not open", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const module = path.join(root, "empty.ts")
      fs.writeFileSync(module, "export const other = 1\n")
      expect(yield* Effect.flip(open(root, { modules: [module] }))).toMatchObject({
        _tag: "SessionNotOpened",
        detail: expect.stringContaining("exports no sessionModule")
      })
    })
  ))
