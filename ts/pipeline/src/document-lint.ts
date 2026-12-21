/**
 * `DocumentLint` — the pivot's semantic lint (`pivot-schema lint`) over a
 * capture's assembled documents, at once.
 *
 * The cut reads its reports for the steps a party's own stack refuses to build
 * (`./unsendable.ts`): the lint holds the stack's reader and its preconditions,
 * so the cut states no second copy of the SIP grammar. The pipeline spawns
 * nothing: a deployment binds this service to the binary it builds.
 */
import type { Lint, Pivot } from "@sip/contracts"
import * as Context from "effect/Context"
import type * as Effect from "effect/Effect"

export interface Interface {
  /**
   * One report per document of `documents`, in their order. A lint that
   * cannot run is a defect: a cut whose documents went unread has no answer.
   */
  readonly lint: (documents: ReadonlyArray<Pivot.PivotV3>) => Effect.Effect<ReadonlyArray<Lint.Report>>
}

export class Service extends Context.Service<Service, Interface>()("@sip/pipeline/DocumentLint") {}

export * as DocumentLint from "./document-lint.js"
