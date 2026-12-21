/**
 * The cut's `DocumentLint` (`@sip/pipeline`): `pivot-schema lint --lines`
 * (`@sip/toolchain` `PivotSchemaCli`), one process per capture's documents.
 * The binary is the one `PIVOT_SCHEMA_BIN` names, else upstream's release
 * build. A lint that cannot run, or answers no report for a document, is a
 * defect of the cut.
 */
import { DocumentLint } from "@sip/pipeline"
import { PivotSchemaCli } from "@sip/toolchain"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"

/** The lint over the binary {@link PivotSchemaCli} resolves. */
export const layer = Layer.effect(
  DocumentLint.Service,
  Effect.gen(function*() {
    const cli = yield* PivotSchemaCli.Service
    return DocumentLint.Service.of({
      lint: (documents) => cli.lintLines(documents).pipe(Effect.orDie)
    })
  })
).pipe(Layer.provide(PivotSchemaCli.layer))

export * as CutDocumentLint from "./document-lint.js"
