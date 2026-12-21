/**
 * The NEUTRAL cut of one capture: what the base's case generator
 * (`base-generator.ts`) makes of a flows document when no deployment states a
 * rule. The flows document is the one `*.flows.json` the capture's source
 * directory holds. The system under test is the address set a statement
 * (`Sut.StatedSut`) names for the capture, else the address that took the
 * capture's earliest dialog-creating INVITE. A set holding both addresses of
 * an element that takes a call on one and sends it on from the other makes
 * both hops of the call boundaries of the cut, so its case dials the called
 * side the capture shows; its legs are joined into calls by
 * the Call-ID derivation (`derivation.ts`) and the leg rules of the policy the
 * `CaseAssembler` is bound to (the base generator binds the neutral policy with
 * the derivation and the rules its caller names, and the reading of why each
 * attempt ended, `ChainReading.observedChain`), and each call at its boundary
 * is cut and assembled under that policy, which states nothing the capture does
 * not show; each call is named `<capture stem>-<n>` in cut order, so a document
 * cut again names its calls as before. Each case is written as
 * `cases/<id>/<id>.v3.json` with its `resources/`, every refusal as an
 * `excluded.json` record beside them, and each case's name line, its call key
 * among it, in `names.json` (`cut-contract.ts`, `neutral-names.ts`). A case
 * neither written nor refused is in `failed`, with why; a lint that fails
 * fails the capture (`DocumentLint.LintFailed`), its previous cut left as it was.
 */
import { type Pivot as PivotDoc, Flows, Pivot } from "@sip/contracts"
import { CaseAssembler, Cut, FlowsFile, HeaderPairJoin, Parts, Plan, Profile, Sut } from "@sip/pipeline"
import { type ExclusionRecord, exclusionRecordOf } from "@sip/pipeline/exclusion-record"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Schema from "effect/Schema"
import * as path from "node:path"
import { documentFile, linkDocument } from "./case-dir.js"
import { type CaptureWork, NAMES_FILE } from "./cut-contract.js"
import { EXCLUDED } from "./excluded.js"
import { nameLinesOf } from "./neutral-names.js"

/** A plan classifying no number: the neutral cut reads no numbering plan. */
const NO_PLAN = new Plan.Plan({ default_cc: "", countries: [], max_composed_prefix: 0, fake_prefix: "" })

/** Every IPv4 address: the system under test may sit anywhere. */
const ANY_ADDRESS = new Profile.SutProfile(["0.0.0.0/0"])

/** What the cut made of one capture: the ids of the cases it wrote and the refusals it recorded. */
export interface NeutralCut {
  readonly cases: ReadonlyArray<string>
  readonly refused: ReadonlyArray<ExclusionRecord>
  /** The system under test the cut decided, and why. */
  readonly sut: string
  /** The leg rules of a `skip` set the cut left out, the flows document projecting not their headers. */
  readonly skipped: ReadonlyArray<HeaderPairJoin.SkippedRule>
  /** The cases neither cut nor refused, each with why: its assembly threw, or the lint could not read its document. */
  readonly failed: ReadonlyArray<{ readonly caseId: string; readonly error: string }>
}

/** The name of `capture`'s `n`th call: its file name's stem and the number. */
const nameOf = (capture: string, n: number): string => `${capture.replace(/\.(pcapng|pcap)(\.gz)?$/, "")}-${n}`

/** One case written into `caseDir`: its document and its resources. */
const writeCase = (caseDir: string, id: string, pivot: PivotDoc.PivotV3, resources: ReadonlyArray<{ relPath: string; bytes: Uint8Array }>) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    yield* fs.makeDirectory(path.join(caseDir, "resources"), { recursive: true })
    yield* fs.writeFileString(path.join(caseDir, documentFile(id)), Pivot.emitPivot(pivot))
    for (const resource of resources) yield* fs.writeFile(path.join(caseDir, resource.relPath), resource.bytes)
    yield* linkDocument(caseDir, id)
  })

/** The capture's flows document cannot be read, or not under the bound leg rules; `reason` says why. */
export class Unreadable extends Schema.TaggedError<Unreadable>()("NeutralCut.Unreadable", { reason: Schema.String }) {
  override get message(): string {
    return this.reason
  }
}

/** The statement names a set `work`'s capture has no call to cut at; `reason` says why. */
export class StatedSetUnfit extends Schema.TaggedError<StatedSetUnfit>()("NeutralCut.StatedSetUnfit", { reason: Schema.String }) {
  override get message(): string {
    return this.reason
  }
}

/** The one flows document (`*.flows.json`) `work`'s source directory holds, read. */
const flowsOf = (work: CaptureWork) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const named = (yield* fs.readDirectory(work.srcDir)).filter((file) => file.endsWith(".flows.json"))
    if (named.length !== 1) {
      return yield* new Unreadable({ reason: `${work.srcDir} holds ${named.length} flows documents, not one` })
    }
    const flows = yield* Effect.try({
      try: () => FlowsFile.readFlowsFile(path.join(work.srcDir, named[0]!)),
      catch: (error) => new Unreadable({ reason: `${named[0]}: ${String(error)}` })
    })
    if (flows.schema !== Flows.EMIT_SCHEMA_VERSION) {
      return yield* new Unreadable({ reason: `${named[0]}: flows schema ${flows.schema}, expected ${Flows.EMIT_SCHEMA_VERSION}` })
    }
    return flows
  })

/** Why the capture index of a flows document could not be built, with the remedy where a leg rule's header is not projected. */
const indexFailure = (error: unknown): string =>
  error instanceof HeaderPairJoin.UnprojectedHeaders
    ? `${error.message}: name ${error.missing.join(", ")} in the deployment's Tools.emitHeaders`
    : error instanceof Error
    ? error.message
    : String(error)

/**
 * The flows document of `work`, cut and written into its `outDir`, wiped first.
 * Its legs are correlated once, by the assembler's index, and the cut and the
 * case set both read that index. A document that does not project a header a
 * leg rule of a `require` set reads is {@link Unreadable}, naming the
 * deployment's `Tools.emitHeaders`; a rule of a `skip` set is left out of its
 * joins and named in {@link NeutralCut.skipped}. The system under test is the
 * set `stated` names for `work.capture`, detected where it names none; a stated
 * set no dialog-creating INVITE enters, or that leaves no peer, is
 * {@link StatedSetUnfit}, and the capture's previous cut is left as it was.
 */
export const cutCapture = Effect.fn("NeutralCut.cutCapture")(function*(work: CaptureWork, stated?: Sut.StatedSut) {
  const fs = yield* FileSystem.FileSystem
  const assembler = yield* CaseAssembler.Service
  const flows = yield* flowsOf(work)
  const decision = Sut.decideSut(flows, ANY_ADDRESS, work.capture, stated)
  const unfit = decision.stated ? Sut.unfitStatedSet(flows, decision.sut) : undefined
  if (unfit !== undefined) {
    return yield* new StatedSetUnfit({ reason: `${work.capture}: the SUT statement cuts no call: ${unfit}` })
  }
  const index = yield* Effect.try({
    try: () => assembler.index(flows, NO_PLAN),
    catch: (error) => new Unreadable({ reason: `${work.capture}: ${indexFailure(error)}` })
  })
  let n = 0
  const cut = Cut.cutCalls(flows, decision.sut, work.capture, index.correlation, () => nameOf(work.capture, ++n))
  const decided = yield* assembler.cases({
    flows,
    index,
    capture: work.capture,
    ...(work.captureSha256 === undefined ? {} : { captureSha256: work.captureSha256 }),
    specs: cut.calls.map((call) => ({
      id: call.id,
      uac: call.uac,
      uas: [...call.uas],
      defects: [],
      cutLegs: call.legs,
      ...(call.ingressOrdinal === undefined ? {} : { ingressOrdinal: call.ingressOrdinal }),
      ...(call.ingress === undefined ? {} : { ingress: call.ingress }),
      sutNote: decision.evidence
    })),
    sut: decision.sut,
    plan: NO_PLAN,
    parts: Parts.index(flows)
  })
  yield* fs.remove(work.outDir, { recursive: true, force: true })
  yield* fs.makeDirectory(path.join(work.outDir, "cases"), { recursive: true })
  const refused = [
    ...cut.refused.map((refusal) =>
      exclusionRecordOf(refusal, { legs: refusal.legs ?? [], callIds: refusal.callIds ?? [], sut: decision.sut.addresses })
    ),
    ...decided.outcomes.flatMap((outcome) =>
      outcome.refused.map((refusal) =>
        exclusionRecordOf(refusal, { legs: outcome.legs, callIds: outcome.callIds, sut: decision.sut.addresses })
      )
    )
  ]
  const cases: Array<string> = []
  for (const outcome of decided.outcomes) {
    if (outcome.built === undefined) continue
    yield* writeCase(path.join(work.outDir, "cases", outcome.spec.id), outcome.spec.id, outcome.built.pivot, outcome.built.resources)
    cases.push(outcome.spec.id)
  }
  if (refused.length > 0) {
    yield* fs.writeFileString(path.join(work.outDir, EXCLUDED), `${JSON.stringify(refused, null, 2)}\n`)
  }
  if (cases.length > 0) {
    const names = nameLinesOf(flows, cut.calls, new Set(cases))
    yield* fs.writeFileString(path.join(work.outDir, NAMES_FILE), `${JSON.stringify(names, null, 2)}\n`)
  }
  const failed = decided.outcomes.flatMap((outcome) =>
    outcome.error === undefined ? [] : [{ caseId: outcome.spec.id, error: outcome.error }]
  )
  return { cases, refused, sut: decision.evidence, skipped: index.correlation.skipped, failed } satisfies NeutralCut
})
