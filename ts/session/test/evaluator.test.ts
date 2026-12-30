/** What an agent reads back from the code it sends, call after call. */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import type { Answer } from "../src/answer.ts"
import { inSession, type Session } from "./evaluator-harness.ts"

const answersTo = (session: Session, codes: ReadonlyArray<string>) => Effect.forEach(codes, session.run)

/** The answer without what every answer carries. */
const told = ({ printed: _printed, session: _session, ...rest }: Answer) => rest

const done = (value: string, ...names: ReadonlyArray<string>) => ({ _tag: "Done", value, names })

it("keeps variables, functions, classes and types for the next calls, under their types", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        `const rows = yield* Effect.succeed([{ id: "a", status: 200 }, { id: "b", status: 486 }])
type Row = typeof rows[number]
interface Named { name: string }
class Tally { count = 0; add(row: Row) { this.count += row.status; return this } }
enum Side { Caller, Called }
function failing(all: ReadonlyArray<Row>) { return all.filter((row) => row.status > 299) }
rows.length`,
        `const first: Row = failing(rows)[0]!
const tally: Tally = new Tally().add(first)
const named: Named = { name: first.id }
return [tally.count, named.name, Side.Called]`,
        `rows[0]!.stauts`
      ])
      expect(answers.slice(0, 2).map(told)).toEqual([
        done("2", "rows", "Tally", "Side", "failing"),
        done("[ 486, 'b', 1 ]", "first", "tally", "named")
      ])
      expect(told(answers[2]!)).toEqual({
        _tag: "Rejected",
        errors: [{ line: 1, column: 10, message: expect.stringContaining("Did you mean 'status'?") }]
      })
    })
  ))

it("declares a name again with another type, and leaves what an earlier function reads", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        "let count = 1\nconst read = () => count",
        "count += 1\ncount++\n;[count, read()]",
        "const count = \"now text\"\ncount.toUpperCase()",
        "[count, read()]"
      ])
      expect(answers.map(told)).toEqual([
        done("undefined", "count", "read"),
        done("[ 3, 3 ]"),
        done("NOW TEXT", "count"),
        done("[ 'now text', 3 ]")
      ])
    })
  ))

it("refuses code before it runs, at the line and column of the agent's own text", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const refused = yield* answersTo(session, [
        "print(\"ran\")\nconst a = yield* Effect.succeed(1); a.toUpperCase()",
        "const a = 1\nconst b = (a\nb",
        "const a = await Promise.resolve(1)",
        "import { gone } from \"./gone.ts\"",
        "const { FileSystem } = { FileSystem: 1 }\nimport * as Fs from \"effect/FileSystem\"\nyield* Fs.FileSystem",
        "const fixed = 1\nfixed",
        "fixed = 2"
      ])
      const errors = refused.map((answer) => (answer._tag === "Rejected" ? answer.errors[0] : answer._tag))
      expect(errors).toEqual([
        { line: 2, column: 39, message: expect.stringContaining("toUpperCase") },
        { line: 3, column: 1, message: "')' expected." },
        { line: 1, column: 11, message: expect.stringContaining("yield* Effect.promise") },
        { line: 1, column: 22, message: expect.stringContaining("./gone.ts") },
        { line: 3, column: 8, message: expect.stringContaining("Effect.provide") },
        "Done",
        { line: 1, column: 1, message: expect.stringContaining("fixed") }
      ])
      expect(refused[0]!.printed).toBe("")
    })
  ))

it("keeps the names set before a failure, tells the error and what to do next", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        `const later = "before"`,
        `class Refused extends Error { readonly _tag = "Refused"; readonly next = "Free the lane." }
const early = 1
if (early > 0) yield* Effect.fail(new Refused("the lane is held"))
const later = 2`,
        "[early, later]"
      ])
      expect(answers.slice(1).map(told)).toEqual([
        { _tag: "Failed", error: { tag: "Refused", message: "the lane is held", defect: false, next: "Free the lane." }, names: ["Refused", "early"] },
        done("[ 1, 'before' ]")
      ])
    })
  ))

it("tells a defect with the frames of the agent's code", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        `interface Unused {
  erased: true
}

function broken(): number {
  throw new TypeError("no such leg")
}`,
        `const kept = 1

broken()`
      ])
      expect(told(answers[1]!)).toEqual({
        _tag: "Failed",
        error: { tag: "TypeError", message: "no such leg\n  at broken (r1:6:9)\n  at r2:3:7", defect: true },
        names: ["kept"]
      })
    })
  ))

it("tells an expected error that states no message by its fields, else by its tag", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        "yield* Effect.fail({ _tag: \"Busy\", lane: \"a\" })",
        "yield* Effect.never.pipe(Effect.timeout(0))",
        "output(\"r9\")"
      ])
      expect(answers.map((answer) => (answer._tag === "Failed" ? answer.error : answer._tag))).toEqual([
        { tag: "Busy", message: "{ lane: 'a' }", defect: false },
        { tag: "TimeoutError", message: "TimeoutError", defect: false },
        { tag: "NoSuchCall", message: expect.stringContaining("no call r9"), defect: true, next: "It has r1 to r3: `calls()` lists them." }
      ])
    })
  ))

it("tells the causes of an error after its message", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        "yield* Effect.tryPromise(() => Promise.reject(new Error(\"the real reason\")))",
        "yield* Effect.fail(new Error(\"outer\", { cause: new Error(\"middle\", { cause: \"inner\" }) }))"
      ])
      expect(answers.map((answer) => (answer._tag === "Failed" ? answer.error.message : answer._tag))).toEqual([
        expect.stringMatching(/tryPromise\n  caused by: the real reason$/),
        "outer\n  caused by: middle\n  caused by: inner"
      ])
    })
  ))

it("takes the last expression or what the code returns, wherever it returns", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        "const rows = [1, 2]\nif (rows.length === 2) return \"two\"\nconst never = 1\nnever",
        "rows.length",
        "Effect.sync(() => 1)"
      ])
      expect(answers.map(told)).toEqual([done("two", "rows"), done("2"), done(expect.stringContaining("yield*") as never)])
    })
  ))

it("gives a yielded value the type a generator gives it", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answers = yield* answersTo(session, [
        "const answer = yield* Effect.sync(() => Promise.resolve({ status: 200 }))",
        "answer.status",
        "const flag = true as boolean\nyield* (flag ? Effect.succeed(1) : Effect.succeed(\"a\"))",
        `const either = () => flag ? Effect.succeed({ kind: "a", port: 1 } as const) : Effect.succeed({ kind: "b", name: "x" } as const)
const got = yield* either()
got.kind === "a" ? got.port.toFixed(1) : got.name`
      ])
      expect(answers.map(told)).toEqual([
        done("undefined", "answer"),
        { _tag: "Rejected", errors: [{ line: 1, column: 8, message: expect.stringContaining("does not exist on type 'Promise<") }] },
        done("1", "flag"),
        done("1.0", "either", "got")
      ])
    })
  ))

it("shows an Exit by its outcome", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answer = yield* session.run("print(yield* Effect.exit(Effect.succeed(\"heard\")))\nyield* Effect.exit(Effect.fail(\"busy\"))")
      expect(answer).toMatchObject({ _tag: "Done", printed: expect.stringContaining("heard"), value: expect.stringContaining("busy") })
    })
  ))

it("reads a file of the workspace again once it changed, and refuses one that does not typecheck", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const write = (name: string, text: string) => Effect.sync(() => fs.writeFileSync(path.join(session.workspace, name), text))
      const load = `import { greeting, type Greeting } from "./greeting.ts"\nconst typed: Greeting = greeting\ntyped`
      yield* write("word.ts", "export const word = \"hello\"\n")
      yield* write("greeting.ts", `import { Effect } from "effect"\nimport { word } from "./word.ts"\nexport type Greeting = string\nexport const greeting: Greeting = Effect.runSync(Effect.succeed(word))\n`)
      expect(told(yield* session.run(load))).toEqual(done("hello", "greeting", "typed"))
      yield* write("word.ts", "export const word = \"good morning\"\n")
      expect(told(yield* session.run("greeting"))).toEqual(done("hello"))
      expect(told(yield* session.run(load))).toEqual(done("good morning", "greeting", "typed"))
      yield* write("word.ts", "export const word: string = 1\n")
      expect(told(yield* session.run(load))).toEqual({
        _tag: "Rejected",
        errors: [{ line: 1, column: 1, message: expect.stringMatching(/^word\.ts:1:14: /) }]
      })
    })
  ))

it("keeps a name under the type it had when it was set, its file changed or removed since", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const write = (name: string, text: string) => Effect.sync(() => fs.writeFileSync(path.join(session.workspace, name), text))
      const load = `import { legs, Side } from "./call.ts"\nconst leg = legs[0]!\nleg`
      yield* write("leg.ts", "export interface Leg { readonly id: string }\nexport class Side { #own = 1 }\n")
      yield* write("call.ts", `import { type Leg, Side } from "./leg.ts"\nexport { Side }\nexport const legs: ReadonlyArray<Leg> = [{ id: "a" }]\n`)
      expect(told(yield* session.run(load))).toEqual(done("{ id: 'a' }", "legs", "Side", "leg"))
      expect(told(yield* session.run(`import { Side as Same } from "./call.ts"\nconst side: Side = new Same()`))).toEqual(done("undefined", "Same", "side"))
      yield* write("leg.ts", "export interface Leg { readonly id: string; readonly port: number }\nexport class Side { #own = 1 }\n")
      yield* write("call.ts", `import { type Leg, Side } from "./leg.ts"\nexport { Side }\nexport const legs: ReadonlyArray<Leg> = [{ id: "b", port: 5060 }]\n`)
      const missing = (property: string, column: number) => ({
        _tag: "Rejected",
        errors: [{ line: 1, column, message: expect.stringContaining(`Property '${property}' does not exist on type 'Leg'`) }]
      })
      expect(told(yield* session.run("leg.port"))).toEqual(missing("port", 5))
      expect(told(yield* session.run(`import { legs as read } from "./call.ts"\n;[leg.id, read[0]!.port]`))).toEqual(done("[ 'a', 5060 ]", "read"))
      yield* Effect.sync(() => ["leg.ts", "call.ts"].forEach((name) => fs.rmSync(path.join(session.workspace, name))))
      expect(told(yield* session.run("leg.nothing"))).toEqual(missing("nothing", 5))
      expect(told(yield* session.run("leg.id"))).toEqual(done("a"))
    })
  ))

it("imports a file of the workspace that imports JSON", () =>
  inSession((session) =>
    Effect.gen(function*() {
      fs.writeFileSync(path.join(session.workspace, "ports.json"), "{ \"sip\": 5060 }")
      fs.writeFileSync(path.join(session.workspace, "plain.ts"), "import ports from \"./ports.json\"\nexport const plain = ports.sip\n")
      fs.writeFileSync(path.join(session.workspace, "stated.ts"), "import ports from \"./ports.json\" with { type: \"json\" }\nexport const stated = ports.sip\n")
      const answer = yield* session.run("import { plain } from \"./plain.ts\"\nimport { stated } from \"./stated.ts\"\nimport ports from \"./ports.json\"\n;[plain, stated, ports.sip]")
      expect(told(answer)).toEqual(done("[ 5060, 5060, 5060 ]", "plain", "stated", "ports"))
    })
  ))

it("loads no file an import takes only types of", () =>
  inSession((session) =>
    Effect.gen(function*() {
      fs.writeFileSync(path.join(session.workspace, "leg.ts"), "export interface Leg { readonly id: string }\nthrow new Error(\"loaded\")\n")
      expect(told(yield* session.run("import { type Leg } from \"./leg.ts\"\nconst leg: Leg = { id: \"a\" }\nleg.id"))).toEqual(done("a", "leg"))
      expect(told(yield* session.run("import \"./leg.ts\""))).toMatchObject({ _tag: "Failed", error: { message: expect.stringMatching(/^loaded\n  at leg\.ts/) } })
    })
  ))

it("cuts an answer at 20,000 characters and says how to see the rest", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answer = yield* session.run(`const long = "x".repeat(30_000)\nprint("y".repeat(15_000))\nlong`)
      if (answer._tag !== "Done") throw new Error(answer._tag)
      expect(answer.cut).toBe(25_001)
      expect(answer.value).toMatch(/^x{10000}\n\.\.\. 20,000 characters cut\. .*print\(x\.slice/)
      expect(answer.printed).toMatch(/^y{10000}\n\.\.\. 5,001 characters cut\. .*print\(output\("r1"\)\.slice\(10000\)\)/)
      expect(told(yield* session.run("[long.length, output(\"r1\").length]"))).toEqual(done("[ 30000, 15001 ]"))
    })
  ))
