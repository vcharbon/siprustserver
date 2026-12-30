/** What a module of a session does beside its functions: it stops what it holds, loads files of the workspace, prints to the session's log. */
import * as Effect from "effect/Effect"
import * as Option from "effect/Option"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"
import { SessionClient } from "../src/session-client.ts"
import { SessionDirectory } from "../src/session-directory.ts"
import { inSession } from "./evaluator-harness.ts"
import { sessionModule } from "./fixtures/keeper.ts"
import { ask, open, underRoot } from "./process-harness.ts"

it("stops what a module holds, told who asks for it, and refuses what none holds", () =>
  inSession((session) =>
    Effect.gen(function*() {
      yield* session.run("yield* keep(\"a\")\nyield* keep(\"b\")")
      expect(yield* session.stop("lane:a", "another run")).toMatchObject({ said: "a is given to another run", sessionEnded: false })
      expect(yield* session.stop("lane:b")).toMatchObject({ said: "b is given to nobody" })
      expect(yield* Effect.flip(session.stop("lane:a"))).toMatchObject({ _tag: "NothingToStop", target: "lane:a" })
    }), { modules: [sessionModule] }))

it("loads a file of the workspace as it stands", () =>
  inSession((session) =>
    Effect.gen(function*() {
      const file = path.join(session.workspace, "one.ts")
      for (const text of ["1", "2"]) {
        fs.writeFileSync(file, `export default ${text}\n`)
        expect(yield* session.run("yield* defaultOf(\"one.ts\")")).toMatchObject({ _tag: "Done", value: text })
      }
      expect(yield* session.run("yield* defaultOf(\"two.ts\")")).toMatchObject({ value: "the workspace holds no such file" })
    }), { modules: [sessionModule] }))

it("gives a lane back to whoever asks its process, and prints what no call printed in its log", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const { id } = yield* open(root, { modules: [fileURLToPath(new URL("./fixtures/keeper.ts", import.meta.url))] })
      expect(yield* ask(root, id, "yield* keep(\"a\")\nyield* mutter(\"aside\")\n1")).toMatchObject({ _tag: "Done", value: "1", printed: "" })
      expect(fs.readFileSync(path.join(SessionDirectory.directoryOf(root, id), "log"), "utf8")).toContain("aside")
      expect((yield* SessionClient.running(root)).map(({ lanes }) => lanes)).toEqual([["a"]])
      expect(yield* SessionClient.giveBack(root, id, "lane:a", "another run", "2 minutes")).toEqual(Option.some("a is given to another run"))
      expect((yield* SessionClient.running(root)).map(({ lanes }) => lanes)).toEqual([[]])
    })
  ))
