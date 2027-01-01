/**
 * The published JSON Schemas of the formats this package owns, by the file
 * each is published as under `schemas/`. `bin/schemas.ts` writes them and
 * `pivot-schema schema <format>` prints them.
 */
import * as Schema from "effect/Schema"
import * as CompareReport from "./compare-report.js"
import * as Confrontation from "./confrontation.js"
import * as RunReport from "./run-report.js"

/** A format's JSON Schema (draft 2020-12), as the text of its file. */
const published = (title: string, schema: Schema.Top) => (): string => {
  const document = Schema.toJsonSchemaDocument(schema)
  return `${JSON.stringify({
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title,
    ...document.schema,
    ...(Object.keys(document.definitions).length === 0 ? {} : { $defs: document.definitions })
  }, null, 2)}\n`
}

export const PUBLISHED: Readonly<Record<string, () => string>> = {
  "classification.schema.json": published("Classification summary", Confrontation.ClassificationSummary),
  "compare-report.schema.json": published("Compare report", CompareReport.CompareReport),
  "confrontation.schema.json": published("Confrontation record", Confrontation.ConfrontationRecord),
  "run-report.schema.json": published("Run report", RunReport.RunReport)
}
