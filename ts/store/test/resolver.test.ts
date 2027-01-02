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

/** The capture cut again into the cases `named`; the cut's prep. */
const cut = (...named: ReadonlyArray<string>) =>
  Effect.gen(function*() {
    const cuts = yield* Cuts.Service
    const prepId = yield* cuts.open()
    yield* cuts.record({
      prepId,
      capture: CAPTURE,
      flows: null,
      refusals: [],
      cases: named.map((caseId) => ({ caseId, callKey: `key-of-${caseId}`, document: { case: { id: caseId } }, assets: [], ledger: [] }))
    })
    return prepId
  })

it.skipIf(!Server.served)("reads a run's call in the cut it pinned, gone only where the newest cut no longer names it", () =>
  Effect.runPromise(Effect.gen(function*() {
    const pinned = yield* cut(KEPT, GONE)
    const run = yield* (yield* Runs.Service).open({
      capture: CAPTURE,
      lane: "fake",
      mode: "record",
      sessionDir: "/w/trace",
      setKind: "full",
      prepId: pinned,
      identity: CURRENT
    })
    const last = yield* cut(KEPT, GONE)
    yield* cut(KEPT)

    const resolver = yield* Resolver.Service
    const read = (caseId: string) => Effect.map(resolver.resolve(`run${run.id}/${caseId}`), ({ calls, note }) => ({
      call: calls.map(({ prepId, standing }) => ({ prepId, standing })),
      said: note.slice(note.indexOf("): ") + 3)
    }))
    expect(yield* read(KEPT)).toEqual({ call: [{ prepId: pinned, standing: true }], said: `prep${pinned}` })
    expect(yield* read(GONE)).toEqual({
      call: [{ prepId: pinned, standing: false }],
      said: `prep${pinned} (not in the capture's standing cut; last named by prep${last})`
    })
  }).pipe(Effect.provide(services))))
