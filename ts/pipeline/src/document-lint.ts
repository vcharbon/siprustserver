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
import * as Schema from "effect/Schema"

/**
 * The lint did not answer one report per document: it did not start, refused
 * the work, or answered what does not read as reports. The capture it was
 * linting has no cut, and `detail` says why.
 */
export class LintFailed extends Schema.TaggedError<LintFailed>()("DocumentLint.LintFailed", {
  detail: Schema.String
}) {
  override get message(): string {
    return `the document lint failed: ${this.detail}`
  }
}

export interface Interface {
  /** One report per document of `documents`, in their order. */
  readonly lint: (documents: ReadonlyArray<Pivot.PivotV3>) => Effect.Effect<ReadonlyArray<Lint.Report>, LintFailed>
}

export class Service extends Context.Service<Service, Interface>()("@sip/pipeline/DocumentLint") {}

export * as DocumentLint from "./document-lint.js"
