/**
 * The fingerprints a capture's ingest and cut are held against, read now, and
 * the roots a source may be added from. A deployment that composes no tools or
 * no roots is refused by what it lacks (`SourcesUncomposed`), never as a defect.
 */
import { Fingerprint, Roots, Tools } from "@sip/corpus"
import { Effect } from "effect"
import { SourcesUncomposed } from "./api.ts"

/** `read`, refused where the deployment composes no tools or no roots; any other failure is a defect. */
export const composed = <A, E, R>(read: Effect.Effect<A, E, R>): Effect.Effect<A, SourcesUncomposed, R> =>
  read.pipe(
    Effect.catch((error) =>
      error instanceof Tools.ToolUnavailable || error instanceof Roots.RootsUnstated
        ? Effect.fail(new SourcesUncomposed({ reason: error.message }))
        : Effect.die(error)
    )
  )

/** What decides an extraction and a cut, as the source list and the pcap list ask the store under. */
export const current = composed(Effect.all({
  extractorHash: Fingerprint.extractorNow,
  cutFingerprint: Fingerprint.cutNow
}))

export * as Fingerprints from "./fingerprints.ts"
