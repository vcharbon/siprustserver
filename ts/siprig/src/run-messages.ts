/**
 * The calls of a case as a session's code reads them (`@sip/corpus`
 * `recorded-call.ts`), with the headers the rig stamped on them to reach the
 * lane, which the run configuration of the bundle states.
 */
import { type Evidence as CallEvidence, evidenceOf as callEvidenceOf, jsonAt, RecordedCall } from "@sip/corpus/report/recorded-call"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { type Stamps, stampsOf } from "./run-reach.ts"

/** A bundle's files. */
export interface Evidence extends CallEvidence {
  /** Its run configuration; null where it holds none. */
  readonly config: unknown
}

/** What a case that wrote no bundle holds. */
export const NONE: Evidence = { recording: {}, pivot: null, media: null, audio: [], config: null }

/** What the bundle at `dir` holds; nothing where its case wrote none. */
export const evidenceOf = (dir: string | undefined) =>
  dir === undefined
    ? Effect.succeed(NONE)
    : Effect.map(Effect.all([callEvidenceOf(dir), jsonAt(path.join(dir, "run-config.json"))]), ([calls, config]): Evidence => ({ ...calls, config }))

/** What `evidence` holds of the calls of the case `title`. */
export class Evidenced extends RecordedCall {
  /** The headers the rig stamped to reach the lane. */
  readonly stamps: Stamps

  constructor(evidence: Evidence, title: string) {
    super(evidence, title)
    this.stamps = stampsOf(evidence.config)
  }
}
