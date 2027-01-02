/** The words an agent is told: errors at its own places, and refusals that say what to write. */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import type { Answer } from "../src/answer.ts"
import { general } from "../src/general.ts"
import { inSession } from "./evaluator-harness.ts"
import { sessionModule as gates } from "./fixtures/gates.ts"

const errorOf = (answer: Answer) =>
  answer._tag === "Rejected" ? answer.errors.map(({ column, line, message }) => `${line}:${column} ${message}`).join("\n") : answer._tag === "Failed" ? answer.error : answer._tag

it("shows an error, wherever it is told, with the frames of the agent's code alone", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const thrown = `interface Erased { a: 1 }
function broken(): number {
  throw new TypeError("no such leg", { cause: Object.assign(new Error("closed"), { port: 5060 }) })
}`
      yield* session.run(thrown)
      const answer = yield* session.run("const error = yield* Effect.flip(Effect.try({ try: broken, catch: (cause) => cause as Error }))\nprint([error, 1])\nconsole.error(error)\nerror")
      const stack = (indent: string) =>
        `TypeError: no such leg\n${indent}    at broken (r1:3:9) {\n${indent}  [cause]: Error: closed\n${indent}      at broken (r1:3:61) {\n${indent}    port: 5060\n${indent}  }\n${indent}}`
      expect(answer).toMatchObject({ value: stack(""), printed: `[\n  ${stack("  ")},\n  1\n]\n${stack("")}\n` })
      yield* Effect.callback<void>((resume) => {
        setTimeout(() => {
          session.stray(new Error("adrift"))
          resume(Effect.void)
        }, 0)
      })
      expect(yield* session.run("output(\"r2\").split(\"\\n\").at(-2)")).toMatchObject({ value: "[an error outside every call] Error: adrift" })
    })
  ))

it("names the texts of help and examples that a call asked for and did not show", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const lost = yield* session.run("help(\"wait\")\nexamples(\"session\")\nhelp(output, \"bash\")")
      expect(lost).toMatchObject({ _tag: "Done", notShown: ["help(\"wait\")", "examples(\"session\")"], value: expect.stringMatching(/^What a call has printed[^]*Runs a shell command/) })
      expect(yield* session.run("print(help(\"wait\"), examples(\"session\"))\nhelp()")).not.toHaveProperty("notShown")
    })
  ))

it("says stopped only of a call that a stop ended", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answer = yield* session.run("const fiber = yield* Effect.forkChild(Effect.never)\nyield* Fiber.interrupt(fiber)\nyield* Fiber.join(fiber)")
      expect(errorOf(answer)).toMatchObject({ tag: "Interrupted", defect: false })
      expect(yield* session.run("calls()[0]!.state")).toMatchObject({ value: "failed" })
    })
  ))

it("refuses what a session does not run, with what to write instead", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const refused = yield* Effect.forEach([
        "yield* [1, 2]",
        "yield* Option.some(1)",
        "const f = (n: number) => Effect.succeed(n)\n;[1, 2].map((n) => yield* f(n))",
        "const { readFileSync } = require(\"node:fs\")"
      ], session.run)
      expect(refused.map(errorOf)).toEqual([
        "1:8 `yield*` takes an Effect, and this is a value of type number[]: write it without `yield*`.",
        "1:8 `yield*` takes an Effect, and this is a value of type Option<number>: write it without `yield*`.",
        expect.stringMatching(/^2:20 .*Effect\.forEach/),
        expect.stringMatching(/^1:26 require\(\.\.\.\) is not offered.*import/)
      ])
      fs.writeFileSync(path.join(session.workspace, "leg.ts"), "export interface Leg { readonly id: string }\n")
      fs.writeFileSync(path.join(session.workspace, "again.ts"), "export { Leg } from \"./leg.ts\"\nexport const one = 1\n")
      expect(errorOf(yield* session.run("import { one } from \"./again.ts\""))).toMatch(/^1:1 again\.ts:1:10: .*export type/)
      expect(yield* session.run("import { Leg } from \"./leg.ts\"\nconst leg: Leg = { id: \"a\" }\nleg.id")).toMatchObject({ value: "a" })
    })
  ))

it("refuses to declare the name of a function it offers, a module's too, and its examples declare none", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const refused = yield* Effect.forEach([
        "const rows = 1\nconst { code, output } = { code: 0, output: \"\" }",
        "import { readFile as bash } from \"node:fs\"",
        "function open() {}",
        "const jobs = 1"
      ], session.run)
      expect(refused.map(errorOf)).toEqual([
        "2:15 `output` is a function of the session: give this another name.",
        "1:22 `bash` is a function of the session: give this another name.",
        "1:10 `open` is a function of the session: give this another name.",
        "1:7 `jobs` is a function of the session: give this another name."
      ])
      fs.writeFileSync(path.join(session.workspace, "helpers.ts"), "export const one = 1\n")
      const examples = general.examples.filter(({ topic }) => topic === "session")
      const answers = yield* Effect.forEach(examples.flatMap(({ code }) => code.split("// the next call")), session.run)
      expect(answers.map(({ _tag }) => _tag)).toEqual(answers.map(() => "Done"))
      expect(yield* session.run("import { Effect } from \"effect\"\noutput(\"r1\")\nyield* Effect.succeed(typeof bash)")).toMatchObject({ value: "function" })
    }), { modules: [gates] }))

it("gives by its name what a file of the workspace may state, beside the modules to import", () => {
  const formats = Effect.succeed([{ name: "gate.toml", summary: "How a gate stands. It opens once.", declarations: () => "width: number, required\n  In metres." }])
  return inSession((session) =>
    Effect.gen(function*() {
      expect(yield* session.run("print(help(\"gate.toml\"))")).toMatchObject({ printed: "How a gate stands. It opens once.\n\nwidth: number, required\n  In metres.\n" })
      expect(yield* session.run("print(help())")).toMatchObject({ printed: expect.stringMatching(/^ {2}gate\.toml: How a gate stands\.$/m) })
    }), { modules: [{ ...gates, formats }] })
})
