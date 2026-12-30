/**
 * The cases a session hands to `run`, as the cells of one run on a lane: each
 * written under the run's directory, its document passing the pivot schema
 * lint. A case may state no `call-records` claim, on any lane. The id of a
 * case's cell is the case's own, and its n-th one's in the run ends with
 * `-n`: a case run several times, or two cases of one id.
 */
import { calledOf, type CaseCompiler, dialledCallersOf, egressOf } from "@sip/campaign-runner/cases"
import type { Cell } from "@sip/campaign-runner/cell"
import { unansweredOf } from "@sip/campaign-runner/claims"
import { pivotLint } from "@sip/campaign-runner/lint"
import { aloneRefusalOf } from "@sip/campaign-runner/operation-needs"
import { caseRefusal, isAlone } from "@sip/campaign-runner/selection"
import { type Answered, answeredOf } from "@sip/campaign-runner/source-cells"
import { Pivot, Postcondition } from "@sip/contracts"
import { CompiledCell, OperationStep } from "@sip/rig"
import type { Declared } from "@sip/workspace/campaign-tags"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import { createHash } from "node:crypto"
import * as path from "node:path"
import { CaseBroken } from "./run-errors.ts"
import type { Case } from "./run-surface.ts"
import { RunTurns } from "./run-turns.ts"

/** What the pack writes a case's cell with. */
export type SourceCompiler<C extends Cell, R> = Pick<CaseCompiler<C, never, never, R>, "gates" | "writeSource" | "cellOfSource">

const NEXT = "Correct the case and run it again."

export const broken = (detail: string, next = NEXT) => new CaseBroken({ detail, next })

/** `compiled`, each wait it states no time for bounded by `within` seconds: a message it expects, and its end. */
export const boundedBy = (compiled: Case, within: number): Case => {
  const ms = Math.round(within * 1000)
  const { document } = compiled
  return { ...compiled, document: { ...document, timing: { ...document.timing, expect_budget_ms: ms, settle_budget_ms: ms } } }
}

/** `compiled` as a lane answers its claims; a claim on the call's records is its own to state. */
const claimed = (compiled: Case): Result.Result<Answered, string> =>
  compiled.claims[Postcondition.CALL_RECORDS] === undefined
    ? Result.succeed({ compiled, notRequested: unansweredOf(compiled.document, compiled.claims) })
    : answeredOf(compiled)

/** `cases`, each `times` times, every one under an id of its own. */
const numbered = (cases: ReadonlyArray<Case>, times: number): ReadonlyArray<Case> => {
  const taken = new Set<string>()
  const counts = new Map<string, number>()
  return Array.from({ length: times }, () => cases).flat().map((one) => {
    let n = counts.get(one.id) ?? 0
    let id: string
    do {
      n += 1
      id = n === 1 ? one.id : `${one.id}-${n}`
    } while (taken.has(id))
    counts.set(one.id, n)
    taken.add(id)
    return { ...one, id }
  })
}

/** Cases read at once. */
const AT_ONCE = 8

/** What tells a case from another for the lint: its document, `text`, and its resources, to the byte. */
const linted = (text: string, { resources }: Case): string => {
  const hash = createHash("sha256").update(text)
  for (const [resource, content] of Object.entries(resources)) hash.update(`\0${resource}\0${content.length}\0`).update(content)
  return hash.digest("hex")
}

/** The lint of a session's cases by the binary `pivotSchema` names, which is made ready once; a case it passed, its resources the same, is not read again. */
export const linter = <R>(pivotSchema: Effect.Effect<string, Error, R>) => {
  const passed = new Set<string>()
  let ready: Effect.Success<ReturnType<typeof pivotLint>> | undefined
  const readied = Effect.suspend(() =>
    ready === undefined ? Effect.tap(pivotLint(pivotSchema), (lint) => Effect.sync(() => void (ready = lint))) : Effect.succeed(ready)
  )
  const notRun = (id: string) => (error: { readonly message: string }) =>
    broken(`the lint of ${id} did not run: ${error.message}`, "Build pivot-schema, or name one with PIVOT_SCHEMA_BIN.")
  return (cases: ReadonlyArray<Case>) =>
    Effect.forEach(cases, (one) =>
      Effect.gen(function*() {
        const text = yield* Effect.try({
          try: () => Pivot.emitPivot(one.document),
          catch: (error) => broken(`${one.id} is no valid document: ${error instanceof Error ? error.message : String(error)}`)
        })
        const known = linted(text, one)
        if (passed.has(known)) return
        const lint = yield* Effect.mapError(readied, notRun(one.id))
        const fs = yield* FileSystem.FileSystem
        const findings = yield* fs.makeTempDirectoryScoped({ prefix: "case-lint-" }).pipe(
          Effect.flatMap((scratch) => CompiledCell.write(scratch, one)),
          Effect.flatMap((dir) => lint(path.join(dir, CompiledCell.DOCUMENT_FILE))),
          Effect.scoped,
          Effect.mapError(notRun(one.id))
        )
        if (findings.length > 0) return yield* broken(`${one.id} fails the pivot schema lint: ${findings.join("; ")}`)
        passed.add(known)
      }), { concurrency: AT_ONCE, discard: true })
}

export interface Asked<C extends Cell, R> {
  readonly compiler: SourceCompiler<C, R>
  readonly declared: Declared
  /** Fails with what is wrong with a case ({@link linter}). */
  readonly lint: (cases: ReadonlyArray<Case>) => Effect.Effect<void, CaseBroken, R>
  /** The run's directory. */
  readonly directory: string
  readonly times: number
  /** Seconds. */
  readonly within: number
}

/** The cells of `cases` for one run, written; the ids of those that claim nothing of their call records; and what each dials, by id. */
export const cellsOf = Effect.fn("RunCells.cellsOf")(function*<C extends Cell, R>(cases: ReadonlyArray<Case>, asked: Asked<C, R>) {
  const { compiler, declared } = asked
  const reasons: Array<string> = []
  const answered: Array<Answered> = []
  for (const one of cases) {
    const why = CompiledCell.meaningOf(one)
    if (why !== undefined) reasons.push(`${one.id}: ${why}`)
    const claims = claimed(one)
    if (Result.isFailure(claims)) reasons.push(claims.failure)
    else answered.push({ ...claims.success, compiled: boundedBy(claims.success.compiled, asked.within) })
  }
  if (reasons.length > 0) return yield* broken(reasons.join("; "))
  yield* asked.lint(answered.map(({ compiled }) => compiled))
  const unrequested = new Map(answered.map(({ compiled, notRequested }) => [compiled.document, notRequested]))
  const runs = numbered(answered.map(({ compiled }) => compiled), asked.times)
  const cells = yield* Effect.forEach(runs, (compiled) =>
    Effect.gen(function*() {
      const { document } = compiled
      const tags = compiled.tags ?? []
      const alone = isAlone(declared, tags)
      const refused = caseRefusal(declared, compiled.id, tags, { healMs: 0, healRealClockOnSimulatedMs: 0 }) ??
        aloneRefusalOf(compiled.id, OperationStep.operationsOf(document), alone)
      if (refused !== undefined) return yield* broken(refused)
      const egress = egressOf(document)
      if (egress === undefined) return yield* broken(`${compiled.id}: its calls reach no endpoint`)
      const dir = yield* compiler.writeSource(path.join(asked.directory, "cells"), compiled).pipe(
        Effect.mapError((error) => broken(`${compiled.id} is not written: ${error.message}`, "Free the disk, or read the error."))
      )
      return compiler.cellOfSource({ compiled, notRequested: unrequested.get(document) ?? [] }, {
        dir,
        source: { file: compiled.case, text: "" },
        tags,
        alone,
        called: calledOf(document),
        dialledCallers: dialledCallersOf(document),
        egress,
        gates: compiler.gates
      })
    }), { concurrency: AT_ONCE })
  return {
    cells,
    unclaimed: new Set(runs.filter(({ claims }) => claims[Postcondition.CALL_RECORDS] === undefined).map(({ id }) => id)),
    dials: new Map(runs.map(({ document, id }) => [id, RunTurns.dialOf(document)]))
  }
})

export * as RunCells from "./run-cells.ts"
