/**
 * WHICH cases a capture yields, and what refused the rest.
 *
 * The cut proposes a case per call (`./cut.ts`); this file decides whether each
 * one is written. The ORDER is the whole of it:
 *
 * 1. every refusal that needs no document is decided first — the CAPTURE tier
 *    (the family alone) ahead of the CASE tier (the family plus the cut's
 *    vantages, the pipeline's own rules ahead of the policy's), so a rule never
 *    sees more than its decision needs — and such a case is never assembled;
 * 2. the assembled documents are linted, all at once ({@link proposeCases}
 *    stops here, and its caller lints them through `./document-lint.ts`);
 * 3. each assembled document, with its lint report, is read for the refusals
 *    only a document can state — the pipeline's own (`./document-rules.ts`)
 *    ahead of the deployment's, and every rule that fires is recorded, because
 *    refusals are all-that-apply ({@link decideCases}).
 *
 * Deciding is separated from writing on purpose: a generator writes the cases
 * and a registry sync only READS what the generator would do with each hit, and
 * both must answer identically or the registry and the case tree drift apart.
 *
 * QUARANTINE is the refusal lane's falsifier and nothing else: under it, a
 * refused case is assembled anyway and the document rides {@link
 * CaseOutcome.quarantined} so a caller can replay what the refusal deleted,
 * unless an `unrunnable` document rule says no run of it can end or an
 * `untrusted` refusal says no run of it speaks to the call. It never
 * changes which cases are generated — `built` and `refused` answer
 * identically with it on and off — because a falsifier that moved the corpus
 * would be measuring itself.
 */
import type { Flows, Lint } from "@sip/contracts"
import { assemble, type Assembled } from "./assemble.js"
import { type CaptureIndex, indexOf } from "./capture-index.js"
import type { CaseSpec } from "./case-spec.js"
import { caseCallIds } from "./cut.js"
import type { PartsIndex } from "./parts.js"
import type { Plan } from "./plan.js"
import type { CasePolicy, Refusal } from "./policy.js"
import { CAPTURE_RULES, type CaptureInput, type CaptureRule } from "./capture-rules.js"
import { CASE_RULES, type CaseRule, type RefusalInput } from "./case-rules.js"
import { ofDocument } from "./document-facts.js"
import { DOCUMENT_RULES, type DocumentInput, type DocumentRule } from "./document-rules.js"
import { refusalOf, type RefusalSite } from "./refusal-rule.js"
import type { SutSet } from "./sut.js"
import { unreadOf } from "./unsendable.js"

/** One proposed case, decided. */
export interface CaseOutcome {
  readonly spec: CaseSpec
  /** The case's own legs: `cutLegs`, else the vantages' — what its refusals are recorded against. */
  readonly legs: ReadonlyArray<number>
  /** The case's own correlated calls (`cut.ts::caseCallIds`). */
  readonly callIds: ReadonlyArray<string>
  /** The assembled document, where the case is generated. */
  readonly built?: Assembled
  /** What refused it. Empty exactly where the case is generated. */
  readonly refused: ReadonlyArray<Refusal>
  /** The assembly's own failure, where it threw: no document, and no silence. */
  readonly error?: string
  /**
   * What the refusal deleted, assembled anyway — only under `quarantine`, only
   * on a refused case. A caller replays this to falsify the refusal.
   */
  readonly quarantined?: Assembled
  /** Why there is no quarantined document: assembly threw. */
  readonly quarantineError?: string
}

/** What a capture yields, in the order a report states it. */
export interface CaptureCases {
  readonly outcomes: ReadonlyArray<CaseOutcome>
  /** Every refusal, across every proposed case. */
  readonly refused: ReadonlyArray<Refusal>
}

export interface CaseSetInput {
  readonly flows: Flows.FlowsDoc
  readonly capture: string
  /** Each file of the capture's SHA-256, as its ingest record holds them: every case's `source.capture_sha256`. */
  readonly captureSha256?: ReadonlyArray<string>
  readonly specs: ReadonlyArray<CaseSpec>
  readonly sut: SutSet
  readonly plan: Plan
  readonly policy: CasePolicy
  /**
   * The capture's index, the one its cut read (`./capture-index.ts`), built of
   * this `flows` under this `plan`: every case's calls and topology are read
   * off it, nothing here correlates the legs again, and an index of another
   * document or plan is a defect.
   */
  readonly index: CaptureIndex
  readonly parts?: PartsIndex
  /** Assemble refused cases too, and carry their documents. Never changes a verdict. */
  readonly quarantine?: boolean
}

/** One spec assembled, or the reason it threw. Never both, never neither. */
const build = (
  input: CaseSetInput,
  spec: CaseSpec
): { readonly built: Assembled } | { readonly error: string } => {
  try {
    return {
      built: assemble({
        flows: input.flows,
        capture: input.capture,
        ...(input.captureSha256 === undefined ? {} : { captureSha256: input.captureSha256 }),
        spec,
        sut: input.sut,
        plan: input.plan,
        policy: input.policy,
        index: input.index,
        ...(input.parts === undefined ? {} : { parts: input.parts })
      })
    }
  } catch (e) {
    return { error: String(e) }
  }
}

/**
 * What a refused case carries under quarantine: the document the refusal
 * deleted, or the reason there is none. A case an `untrusted` refusal drops
 * has none — a run of a document the capture cannot be trusted to state
 * replays no call the wire carried — and neither has a document an
 * `unrunnable` rule fires on — no run of it can be driven to its end; either
 * rule's own line says why. Nothing under quarantine off.
 */
const quarantineOf = (
  input: CaseSetInput,
  spec: CaseSpec,
  refused: ReadonlyArray<Refusal>,
  already?: Assembled
): Pick<CaseOutcome, "quarantined" | "quarantineError"> => {
  if (input.quarantine !== true) return {}
  const untrusted = refused.find((r) => r.disposition === "untrusted")
  if (untrusted !== undefined) return { quarantineError: untrusted.line }
  const attempt = already === undefined ? build(input, spec) : { built: already }
  if (!("built" in attempt)) return { quarantineError: attempt.error }
  const unrunnable = [...DOCUMENT_RULES, ...input.policy.refuseOnDocument]
    .filter((rule) => rule.disposition === "unrunnable")
  const why = onDocument(unrunnable, { caseId: spec.id, capture: input.capture }, documentInput(input, spec, attempt.built))[0]
  return why === undefined ? { quarantined: attempt.built } : { quarantineError: why.line }
}

/** What the case-document tier reads off one assembled document, and its lint report where one ran. */
const documentInput = (input: CaseSetInput, spec: CaseSpec, built: Assembled, lint?: Lint.Report): DocumentInput => ({
  capture: input.capture,
  caseId: spec.id,
  flow: built.pivot.flow,
  calls: built.pivot.calls,
  document: ofDocument(built.pivot),
  ...(lint === undefined ? {} : { lint })
})

/**
 * Every rule of one roster that fires, recorded against the case being decided.
 * One dispatch per TIER, because each takes a different input and nothing here
 * is allowed to be generic over which.
 *
 * ALL-THAT-APPLY, never first-match-wins: a case two rules refuse is refused
 * twice, under both tokens, because each is a separate claim a replay can
 * falsify on its own. The order of the answer is the roster's own, which is the
 * order the records take on disk.
 */
const atCapture = (
  rules: ReadonlyArray<CaptureRule>,
  site: RefusalSite,
  input: CaptureInput
): ReadonlyArray<Refusal> =>
  rules.flatMap((rule) => {
    const finding = rule.refuses(input)
    return finding === undefined ? [] : [refusalOf(rule, site, finding)]
  })

/** Every case-tier rule that fires, in roster order. */
const atCase = (
  rules: ReadonlyArray<CaseRule>,
  site: RefusalSite,
  input: RefusalInput
): ReadonlyArray<Refusal> =>
  rules.flatMap((rule) => {
    const finding = rule.refuses(input)
    return finding === undefined ? [] : [refusalOf(rule, site, finding)]
  })

/** Every case-document-tier rule that fires, in roster order. */
const onDocument = (
  rules: ReadonlyArray<DocumentRule>,
  site: RefusalSite,
  input: DocumentInput
): ReadonlyArray<Refusal> =>
  rules.flatMap((rule) => {
    const finding = rule.refuses(input)
    return finding === undefined ? [] : [refusalOf(rule, site, finding)]
  })

/**
 * One proposed case past every refusal that needs no document: decided
 * there (refused, or broken in assembly), else assembled.
 */
export type Proposal =
  | { readonly decided: CaseOutcome }
  | {
    readonly spec: CaseSpec
    readonly legs: ReadonlyArray<number>
    readonly callIds: ReadonlyArray<string>
    readonly built: Assembled
  }

/**
 * Every case of `input.specs` through the tiers that need no document, each
 * refused there or assembled. A defect where `input.index` was built of
 * another flows document or under another plan than the input's (`indexOf`).
 */
export const proposeCases = (input: CaseSetInput): ReadonlyArray<Proposal> => {
  indexOf(input.index, input.flows, input.plan)
  const proposals: Array<Proposal> = []
  for (const spec of input.specs) {
    const legs = spec.cutLegs ?? [spec.uac.leg, ...spec.uas.map((u) => u.leg)]
    const callIds = caseCallIds(input.flows, input.sut, legs, input.index.correlation)
    // The capture tier first, because it needs strictly less: a rule that
    // decides on the family alone never sees the vantages the cut produced.
    const captured = {
      flows: input.flows,
      capture: input.capture,
      sut: input.sut,
      legs,
      callIds,
      caseId: spec.id
    }
    const site = { caseId: spec.id, capture: input.capture }
    const refusals = [
      ...atCapture([...CAPTURE_RULES, ...input.policy.refuseAtCapture], site, captured),
      ...atCase([...CASE_RULES, ...input.policy.refuse], site, { ...captured, spec })
    ]

    // A case refused before assembly is never assembled.
    if (refusals.length > 0) {
      proposals.push({ decided: { spec, legs, callIds, refused: refusals, ...quarantineOf(input, spec, refusals) } })
      continue
    }
    const attempt = build(input, spec)
    if ("error" in attempt) {
      proposals.push({
        decided: {
          spec,
          legs,
          callIds,
          refused: [],
          error: attempt.error,
          ...(input.quarantine === true ? { quarantineError: attempt.error } : {})
        }
      })
      continue
    }
    proposals.push({ spec, legs, callIds, built: attempt.built })
  }
  return proposals
}

/**
 * Every case of `proposals`, generated or refused: each assembled one read by
 * the case-document tier with its lint report out of `lints`, and a defect
 * where it has none there. A case whose report says the lint could not read
 * its document (`./unsendable.ts` `unreadOf`) ends in `error`, as one whose
 * assembly threw.
 */
export const decideCases = (
  input: CaseSetInput,
  proposals: ReadonlyArray<Proposal>,
  lints: ReadonlyMap<Assembled, Lint.Report>
): CaptureCases => {
  const outcomes = proposals.map((proposal): CaseOutcome => {
    if ("decided" in proposal) return proposal.decided
    const { spec, legs, callIds, built } = proposal
    const lint = lints.get(built)
    if (lint === undefined) throw new Error(`${input.capture}: case '${spec.id}' was assembled and never linted`)
    const unread = unreadOf(lint)
    if (unread !== undefined) {
      return { spec, legs, callIds, refused: [], error: unread, ...(input.quarantine === true ? { quarantineError: unread } : {}) }
    }
    // The pipeline's own document rules first, then the deployment's: the
    // ORDER is the on-disk order, and every rule that fires is recorded.
    const standing = onDocument(
      [...DOCUMENT_RULES, ...input.policy.refuseOnDocument],
      { caseId: spec.id, capture: input.capture },
      documentInput(input, spec, built, lint)
    )
    return standing.length > 0
      ? { spec, legs, callIds, refused: standing, ...quarantineOf(input, spec, standing, built) }
      : { spec, legs, callIds, built, refused: [] }
  })
  return { outcomes, refused: outcomes.flatMap((o) => o.refused) }
}

/** The documents `proposals` assembled, in their order: what the caller lints. */
export const assembledOf = (proposals: ReadonlyArray<Proposal>): ReadonlyArray<Assembled> =>
  proposals.flatMap((proposal) => ("built" in proposal ? [proposal.built] : []))
