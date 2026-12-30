/** A shell command run by a call: its output, its exit code, its stop, and what it leaves running. */
import { NodeServices } from "@effect/platform-node"
import { Liveness } from "@sip/toolchain/liveness"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import type { Answer } from "../src/answer.ts"
import { inSession } from "./evaluator-harness.ts"

const answered = (answer: Answer) => [answer.printed, answer._tag === "Done" ? answer.value : answer._tag]

const runs = (pid: number) => Effect.map(Liveness.ticksOf(pid), (ticks) => ticks !== undefined).pipe(Effect.provide(NodeServices.layer))

/** The number a command writes in `file`, once it stands whole. */
const written = (file: string) =>
  Effect.gen(function*() {
    while (!fs.existsSync(file)) yield* Effect.sleep("20 millis")
    return Number(fs.readFileSync(file, "utf8"))
  })

const writePid = (pid: string, name: string) => `echo ${pid} > ${name}.tmp; mv ${name}.tmp ${name}`

it("runs a command in the workspace, prints both its outputs in order and gives its exit code", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const ran = yield* session.run(`const ran = yield* bash("pwd; echo two >&2; printf three; exit 3")\nran`)
      expect(answered(ran)).toEqual([`${session.workspace}\ntwo\nthree\n`, "exit 3"])
      expect(answered(yield* session.run("[ran.code, ran.output.split(\"\\n\").length]"))).toEqual(["", "[ 3, 3 ]"])
      expect(answered(yield* session.run("yield* bash(\"kill -TERM $$\")"))).toEqual(["", "exit 143"])
    })
  ))

it("ends, on a stop, a command that ignores SIGTERM with what it started", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const command = `trap '' TERM; echo begun; sleep 3600 & ${writePid("$!", "child")}; wait; wait`
      expect(yield* session.begin(`yield* bash(${JSON.stringify(command)})`)).toMatchObject({ _tag: "Running", id: "r1" })
      const child = yield* written(path.join(session.workspace, "child"))
      expect(answered(yield* session.run("output(\"r1\")"))).toEqual(["", "begun\n"])
      expect(yield* session.stop("r1")).toMatchObject({ said: "r1 is stopped" })
      expect(yield* runs(child)).toBe(false)
    })
  ))

it("answers when the command ends, though what it left running holds its output", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answer = yield* session.run(`yield* bash("echo begun; sleep 3600 & ${writePid("$!", "left")}")`)
      const left = yield* written(path.join(session.workspace, "left"))
      yield* Effect.addFinalizer(() => Effect.sync(() => process.kill(left, "SIGKILL")))
      expect(answered(answer)).toEqual(["begun\n", "exit 0"])
      expect(yield* runs(left)).toBe(true)
    }).pipe(Effect.scoped)
  ))
