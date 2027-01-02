/**
 * A call cited by the run that replayed it (`run<N>/<case>`), against a real
 * postgres: the answer names the cut that run pinned, and says the call is
 * gone only where the capture's newest cut no longer names it. The suite
 * builds and drops its OWN database on the test server (`./server.js`).
 */
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import { afterAll, beforeAll, expect, it } from "vitest"
import * as Client from "../src/client.js"
import * as Cuts from "../src/cuts.js"
import * as Resolver from "../src/resolver.js"
import * as Runs from "../src/runs.js"
import * as Sessions from "../src/sessions.js"
import { CURRENT } from "./identity.js"
import * as Server from "./server.js"

const SCRATCH = await Server.scratch("store_resolver_test")
const CAPTURE = "trace.pcap"
const KEPT = `${CAPTURE}-case1`
const GONE = `${CAPTURE}-case2`
const REFUSING = "refusing.pcap"
const REFUSED = `${REFUSING}-case1`
const LIFTED = `${REFUSING}-case2`

beforeAll(async () => {
  if (!Server.served) return
  await Server.fresh(SCRATCH)
  await Server.on(SCRATCH, Server.migrated)
})
afterAll(async () => {
  if (Server.served) await Server.drop(SCRATCH)
})

const services = Layer.mergeAll(Cuts.layer, Runs.layer, Resolver.layer).pipe(
  Layer.provideMerge(Layer.mergeAll(Sessions.layer("/w"), Client.layerFromUrl(Server.urlFor(SCRATCH))))
)

/** `capture` cut again into the cases `named`, each call of `refused` refused under two reasons; the cut's prep. */
const cutOf = (capture: string, named: ReadonlyArray<string>, refused: ReadonlyArray<string> = []) =>
  Effect.gen(function*() {
    const cuts = yield* Cuts.Service
    const prepId = yield* cuts.open()
    yield* cuts.record({
      prepId,
      capture,
      flows: null,
      refusals: refused.map((caseId) => ({ caseId, reasons: ["no-final-answer", "no-bye"], callIds: [`key-of-${caseId}`], detail: "" })),
      cases: named.map((caseId) => ({ caseId, callKey: `key-of-${caseId}`, document: { case: { id: caseId } }, assets: [], ledger: [] }))
    })
    return prepId
  })

/** {@link CAPTURE} cut again into the cases `named`; the cut's prep. */
const cut = (...named: ReadonlyArray<string>) => cutOf(CAPTURE, named)

/** A run of `capture` over the cut `prepId`; its id. */
const ran = (capture: string, prepId: number) =>
  Effect.gen(function*() {
    const runs = yield* Runs.Service
    const run = yield* runs.open({
      capture,
      lane: "fake",
      mode: "record",
      sessionDir: "/w/trace",
      setKind: "full",
      prepId,
      identity: CURRENT
    })
    return run.id
  })

/** What `run<run>/<caseId>` resolves to: its calls, and the note past the run's own head. */
const read = (run: number, caseId: string) =>
  Effect.gen(function*() {
    const resolver = yield* Resolver.Service
    const { calls, note } = yield* resolver.resolve(`run${run}/${caseId}`)
    return {
      call: calls.map(({ prepId, standing }) => ({ prepId, standing })),
      said: note.slice(note.indexOf("): ") + 3)
    }
  })

it.skipIf(!Server.served)("reads a run's call in the cut it pinned, gone only where the newest cut no longer names it", () =>
  Effect.runPromise(Effect.gen(function*() {
    const pinned = yield* cut(KEPT, GONE)
    const run = yield* ran(CAPTURE, pinned)
    const last = yield* cut(KEPT, GONE)
    yield* cut(KEPT)

    expect(yield* read(run, KEPT)).toEqual({ call: [{ prepId: pinned, standing: true }], said: `prep${pinned}` })
    expect(yield* read(run, GONE)).toEqual({
      call: [{ prepId: pinned, standing: false }],
      said: `prep${pinned} (not in the capture's standing cut; last named by prep${last})`
    })
  }).pipe(Effect.provide(services))))

it.skipIf(!Server.served)("says what the standing cut makes of a run's call it refuses, or refuses no more", () =>
  Effect.runPromise(Effect.gen(function*() {
    const pinned = yield* cutOf(REFUSING, [REFUSED], [LIFTED])
    const run = yield* ran(REFUSING, pinned)
    const standing = yield* cutOf(REFUSING, [LIFTED], [REFUSED])

    expect(yield* read(run, REFUSED)).toEqual({
      call: [{ prepId: pinned, standing: false }],
      said: `prep${pinned} (refused by the standing cut prep${standing}: no-final-answer, no-bye)`
    })
    expect(yield* read(run, LIFTED)).toEqual({
      call: [{ prepId: pinned, standing: false }],
      said: `refused by prep${pinned}: no-final-answer, no-bye (cut as a case by the standing cut prep${standing})`
    })
  }).pipe(Effect.provide(services))))
