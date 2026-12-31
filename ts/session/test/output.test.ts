/** What a session keeps of a long output: its two ends, and how much it left out between them. */
import * as Effect from "effect/Effect"
import { expect, it } from "vitest"
import type { Answer } from "../src/answer.ts"
import { inSession } from "./evaluator-harness.ts"

const valueOf = (answer: Answer): string => (answer._tag === "Done" ? answer.value : answer._tag)

/** Code that says of the text `of` whether it is short, starts and ends as stated, and says that `left` characters are left out. */
const kept = (of: string, starts: string, ends: string, left: string): string =>
  `[${of}.length < 2_001_000, ${of}.startsWith(${JSON.stringify(starts)}), ${of}.endsWith(${JSON.stringify(ends)}), ${of}.includes("\\n... ${left} characters left out")]`

const ALL = "[ true, true, true, true ]"

it("keeps the first and the last million characters of what a command wrote, and of one line that long", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const counted = yield* session.run("const counted = yield* bash(\"seq 1 1000000\")\ncounted")
      expect([valueOf(counted), counted.cut]).toEqual(["exit 0", 6_868_902])
      expect(counted.printed).toMatch(/6,868,902 characters cut\. .*output\("r1"\).* file/)
      expect(valueOf(yield* session.run(kept("output(\"r1\")", "1\n2\n", "\n1000000\n", "4,888,896")))).toBe(ALL)
      expect(valueOf(yield* session.run(kept("counted.output", "1\n2\n", "\n1000000", "4,888,896")))).toBe(ALL)
      yield* session.run("yield* bash(\"head -c 5000000 /dev/zero | tr '\\\\0' x; echo; echo ended\")")
      expect(valueOf(yield* session.run(kept("output(\"r4\")", "xxxx", "xx\nended\n", "3,000,007")))).toBe(ALL)
    })
  ))

it("keeps as much of what a call prints", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const answer = yield* session.run("for (let i = 0; i < 5; i++) print(String(i).repeat(1_000_000))")
      expect(answer.cut).toBe(4_980_014)
      expect(valueOf(yield* session.run(kept("output(\"r1\")", "0000", "4444\n", "3,000,005")))).toBe(ALL)
    })
  ))
