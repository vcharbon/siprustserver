/**
 * The cut's `DocumentLint` (`@sip/pipeline`): `pivot-schema lint --lines`
 * (`@sip/toolchain` `PivotSchemaCli`), one process per capture's documents.
 * The binary is the one `PIVOT_SCHEMA_BIN` names, else upstream's release
 * build. A lint that does not start, refuses the work, or answers what does
 * not read as one report per document fails the capture (`LintFailed`).
 */
import { DocumentLint } from "@sip/pipeline"
import { type CliFailed, type CliUnavailable, PivotSchemaCli } from "@sip/toolchain"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import type * as Schema from "effect/Schema"

/** The lint over the binary {@link PivotSchemaCli} resolves. */
export const layer = Layer.effect(
  DocumentLint.Service,
  Effect.gen(function*() {
    const cli = yield* PivotSchemaCli.Service
    return DocumentLint.Service.of({
      lint: (documents) =>
        cli.lintLines(documents).pipe(
          Effect.mapError((failure) => new DocumentLint.LintFailed({ detail: detailOf(failure) }))
        )
    })
  })
).pipe(Layer.provide(PivotSchemaCli.layer))

/** What one failure of the lint process says, on one line. */
const detailOf = (failure: CliFailed | CliUnavailable | Schema.SchemaError): string => {
  switch (failure._tag) {
    case "Toolchain.CliFailed": {
      const said = failure.stderr.trim().split("\n").at(-1) ?? ""
      return `${failure.binary} exited ${failure.exitCode}${said === "" ? " answering no report per document" : `: ${said}`}`
    }
    case "Toolchain.CliUnavailable":
      return `${failure.binary} did not run: ${String(failure.cause)}`
    default:
      return `its reports do not read: ${failure.message}`
  }
}

export * as CutDocumentLint from "./document-lint.js"
