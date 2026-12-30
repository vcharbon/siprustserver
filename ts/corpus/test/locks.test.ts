/**
 * A lock taken by a caller interrupted as it takes it is given back: each of
 * the three takes, interrupted once its holder's file is linked into place
 * and before the take answers, leaves no holder behind.
 */
import { NodeServices } from "@effect/platform-node"
import * as Deferred from "effect/Deferred"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as FileSystem from "effect/FileSystem"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { Roots } from "../src/deployment/index.js"
import * as Locks from "../src/locks.js"

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-locks-test-"))
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }))

const rootsAt = (locks: string) =>
  Roots.layerWith({
    paths: () => Effect.die("unused"),
    pcapRoots: Effect.succeed([]),
    locks: Effect.succeed(locks),
    bench: Effect.die("unused")
  })

const NOW = { waitMs: 0 }

const holdersIn = (dir: string): ReadonlyArray<string> =>
  fs.readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".json"))

describe("a take interrupted as it gets its lock", () => {
  it.each([
    ["the needed lock", Locks.exclusive("thing", "a run", NOW)],
    ["the load limit alone", Locks.largeAlone("a run", NOW)],
    ["the load limit shared", Locks.largeTogether("a run", NOW)]
  ])("%s, gives it back", async (_name, take) => {
    const locks = fs.mkdtempSync(path.join(ROOT, "locks-"))
    const atLink = await Effect.runPromise(Effect.gen(function*() {
      const real = yield* FileSystem.FileSystem
      const linked = yield* Deferred.make<ReadonlyArray<string>>()
      const interrupted = yield* Deferred.make<void>()
      const held = {
        ...real,
        link: (from: string, to: string) =>
          real.link(from, to).pipe(
            Effect.tap(() => Deferred.succeed(linked, holdersIn(locks))),
            Effect.tap(() => Deferred.await(interrupted))
          )
      }
      const taking = yield* Effect.forkChild(take.pipe(Effect.provideService(FileSystem.FileSystem, held)))
      const holders = yield* Deferred.await(linked)
      const interrupting = yield* Effect.forkChild(Fiber.interrupt(taking), { startImmediately: true })
      yield* Deferred.succeed(interrupted, undefined)
      yield* Fiber.join(interrupting)
      return holders
    }).pipe(Effect.provide(rootsAt(locks)), Effect.provide(NodeServices.layer)))
    expect(atLink).toHaveLength(1)
    expect(holdersIn(locks)).toEqual([])
  })
})
