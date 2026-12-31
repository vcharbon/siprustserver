/** Calls that go on beside others: their answers, their variables, their output and their stop. */
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import type { Answer } from "../src/answer.ts"
import { inSession } from "./evaluator-harness.ts"
import { sessionModule as gates } from "./fixtures/gates.ts"

const modules = [gates]

const valueOf = (answer: Answer): string => (answer._tag === "Done" ? answer.value : `${answer._tag}: ${JSON.stringify(answer)}`)

it("answers Running with an id, runs other calls beside it, and gives the value once it ends", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const first = yield* session.begin("print(\"placed\")\nyield* pass(\"a\")\nconst heard = \"both\"\nheard.length")
      expect(first).toEqual({ _tag: "Running", session: "s-test", id: "r1", since: expect.any(String), printed: "placed\n", progress: "at gate a" })
      expect(yield* session.run("heard")).toMatchObject({
        _tag: "Rejected",
        errors: [{ line: 1, column: 1, message: expect.stringMatching(/variable of r1, which still runs/) }]
      })
      expect(valueOf(yield* session.run("calls().map((call) => [call.id, call.state, call.progress])"))).toBe(
        "[ [ 'r1', 'running', 'at gate a' ], [ 'r2', 'running', undefined ] ]"
      )
      const waiting = yield* session.begin("const ended = yield* wait(\"r1\", { seconds: 300 })\n;[ended._tag, ended._tag === \"Done\" && ended.value]")
      expect(waiting._tag).toBe("Running")
      yield* session.run("yield* open(\"a\")")
      expect(valueOf(yield* session.run("yield* wait(\"r3\")"))).toContain("[ 'Done', 4 ]")
      expect(valueOf(yield* session.run("[heard, output(\"r1\")]"))).toBe("[ 'both', 'placed\\n' ]")
    }), { modules }))

it("answers Running with the call waited for as long as that one goes on, however the wait is bounded", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.begin("yield* pass(\"a\")\n7")
      const going = { _tag: "Running", id: "r1", progress: "at gate a" }
      expect(yield* session.run("print(\"looked\")\nyield* wait(\"r1\", 0)")).toMatchObject({ ...going, printed: "looked\n" })
      expect(yield* session.evaluate("yield* wait(\"r1\")", "1100 millis")).toMatchObject({ _tag: "Running", id: "r1", progress: expect.stringMatching(/^at gate a/) })
      expect(yield* session.begin("yield* wait(\"r1\", { seconds: 300 })")).toMatchObject({ ...going, progress: "at gate a; r4 waits for it" })
      expect(yield* session.begin("yield* wait(\"r4\")")).toMatchObject({ ...going, progress: "at gate a; r5 waits for it" })
      expect(yield* session.run("yield* wait(\"r6\")")).toMatchObject({ _tag: "Done" })
      expect(yield* session.run("const before = yield* wait(\"r1\", 0)\nyield* open(\"a\")\nyield* wait(\"r1\")\nbefore")).toMatchObject({ _tag: "Done" })
      expect(valueOf(yield* session.run("yield* wait(\"r1\")"))).toContain("_tag: 'Done', id: 'r1', value: 7")
    }), { modules }))

it("keeps the later value of a name two calls set, the earlier one read by its call", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.run("const result = \"old\"")
      yield* session.begin("const result = yield* Effect.as(pass(\"a\"), 1)")
      expect((yield* session.run("result"))._tag).toBe("Rejected")
      expect((yield* session.run("const result = [\"later\"]"))._tag).toBe("Done")
      yield* session.run("yield* open(\"a\")\nyield* wait(\"r2\")")
      expect(valueOf(yield* session.run("const ended = yield* wait(\"r2\")\n;[result[0], ended._tag === \"Done\" && ended.names]"))).toBe(
        "[ 'later', { result: 1 } ]"
      )
    }), { modules }))

it("prints into the call that runs the code, whoever wrote the function", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.run("const say = (gate: string) => Effect.andThen(pass(gate), Effect.sync(() => { print(`past ${gate}`); console.log(\"%d\", 7) }))")
      yield* session.begin("yield* say(\"a\")")
      yield* session.begin("yield* say(\"b\")")
      yield* session.run("yield* open(\"b\")\nyield* wait(\"r3\")\nyield* open(\"a\")\nyield* wait(\"r2\")")
      expect(valueOf(yield* session.run("[output(\"r2\"), output(\"r3\"), output(\"r4\")]"))).toBe("[ 'past a\\n7\\n', 'past b\\n7\\n', '' ]")
    }), { modules }))

it("takes what a workspace's file prints and what Effect logs as the output of the call", () =>
  inSession((session) =>
    Effect.gen(function*() {
      fs.writeFileSync(path.join(session.workspace, "loud.ts"), "export const loud = () => console.log(\"from the file\")\n")
      const answer = yield* session.run("import { loud } from \"./loud.ts\"\nloud()\nyield* Effect.log(\"from the log\")")
      expect(answer.printed).toMatch(/^from the file\n.*from the log/)
    })
  ))

it("stops a running call: what it cleans up runs first, and the names it had set stay", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.begin(`let state = "waiting"
yield* pass("a").pipe(Effect.onInterrupt(() => Effect.andThen(Effect.yieldNow, Effect.sync(() => { state = "cleaned" }))))
const never = 1`)
      expect(yield* session.stop("r1")).toEqual({ session: "s-test", target: "r1", said: "r1 is stopped", names: ["state"], sessionEnded: false })
      expect(valueOf(yield* session.run("[state, calls()[0]!.state]"))).toBe("[ 'cleaned', 'stopped' ]")
      expect(yield* session.stop("r1")).toMatchObject({ said: "r1 had already ended" })
      expect(yield* Effect.flip(session.stop("r9"))).toMatchObject({ _tag: "NothingToStop", next: "No call runs." })
    }), { modules }))

it("gives by its id the result of what a stop cut short, after later calls too, and none of what the code itself gave up", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.begin("yield* Effect.timeoutOption(hold(\"given up\"), 1)\nconst before = 1\nyield* hold(\"a\")")
      yield* session.run("while (calls()[0]!.progress !== \"at gate a\") yield* Effect.sleep(\"5 millis\")")
      yield* session.begin("yield* Effect.all([hold(\"b\"), hold(\"c\")], { concurrency: 2 })")
      yield* session.begin("yield* pass(\"d\")")
      expect(yield* session.stop("r1")).toMatchObject({ said: "r1 is stopped: `wait(\"r1\")` has its result", names: ["before"] })
      for (const id of ["r3", "r4"]) yield* session.stop(id)
      expect(valueOf(yield* session.run("yield* wait(\"r1\")"))).toBe("{ _tag: 'Stopped', id: 'r1', value: 'a', names: { before: 1 } }")
      expect(valueOf(yield* session.run("yield* wait(\"r3\")"))).toContain("value: [ 'b', 'c' ]")
      expect(valueOf(yield* session.run("yield* wait(\"r4\")"))).toContain("_tag: 'Failed'")
      expect(yield* session.stop("r1")).toMatchObject({ said: "r1 had already ended" })
    }), { modules }))

it("tells in the stopped call's own answer that a wait has its result, where it has one", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const stoppedAt = Effect.fnUntraced(function*(id: string, code: string) {
        const answer = yield* Effect.forkChild(session.run(code), { startImmediately: true })
        yield* session.run(`while (calls().find((call) => call.id === "${id}")!.progress === undefined) yield* Effect.sleep("5 millis")`)
        yield* session.stop(id)
        return yield* Fiber.join(answer)
      })
      const error = { tag: "Stopped", message: "r1 was stopped", defect: false }
      expect(yield* stoppedAt("r1", "yield* hold(\"a\")")).toMatchObject({ _tag: "Failed", error: { ...error, next: "`wait(\"r1\")` has its result" } })
      expect(yield* stoppedAt("r3", "yield* pass(\"b\")")).toHaveProperty("error", { ...error, message: "r3 was stopped" })
    }), { modules }))

it("says so when a stopped call still cleans up at the end of the bound", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.begin("yield* Effect.never.pipe(Effect.onInterrupt(() => pass(\"a\")))")
      expect(yield* session.stop("r1")).toMatchObject({ said: expect.stringContaining("still cleans up") })
      yield* session.run("yield* open(\"a\")\nyield* wait(\"r1\", { seconds: 300 })")
      expect(yield* session.stop("r1")).toMatchObject({ said: "r1 had already ended" })
    }), { modules, cleanUp: "20 millis" }))

it("ends with a call the fibers it forked and what it acquired", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.run(`const ended: Array<string> = []
yield* Effect.acquireRelease(Effect.void, () => Effect.sync(() => { ended.push("released") }))
yield* Effect.forkChild(Effect.never.pipe(Effect.onInterrupt(() => Effect.sync(() => { ended.push("child") }))), { startImmediately: true })`)
      expect(valueOf(yield* session.run("ended.toSorted()"))).toBe("[ 'child', 'released' ]")
    })
  ))

it("offers a module's functions, their help and examples, and answers a started job as Job", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const overview = valueOf(yield* session.run("help()"))
      expect(overview).toContain("gates: gates to wait at\n  pass: Waits until the gate opens.\n  open: Opens a gate: the calls that wait at it go on.\n  option: An option the session was opened with.\n  jobs.start: Starts a job.")
      expect(valueOf(yield* session.run("help(jobs.start)"))).toBe(
        "Starts a job. It answers its page.\n\nstart(): Effect.Effect<Job>\n\ninterface Job {\n  readonly page: string\n}"
      )
      const ofWait = valueOf(yield* session.run("help(\"wait\")"))
      expect(ofWait).toContain("type Waited =")
      expect(ofWait).toContain("`Stopped` where a stop cut short a function that has a result so far: `value` is that result, a list of them where the stop cut several.")
      expect(ofWait).toContain("A stopped call that has none is `Failed`.")
      expect(valueOf(yield* session.run("examples(\"gates\")"))).toBe("// Wait at a gate\nyield* pass(\"a\")")
      expect(yield* session.run("const job: Job = yield* jobs.start()\njob")).toEqual({
        _tag: "Job",
        session: "s-test",
        printed: "",
        id: 12,
        kind: "campaign",
        page: "/jobs/12"
      })
    }), { modules }))
