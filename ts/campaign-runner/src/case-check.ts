/**
 * A case's check in code (ADR-0092 item 13), run in the process that judges
 * its cell over the calls the cell's bundle holds, on every lane. It answers
 * lines of its own, named `case-check`: one failing line for each thing it
 * finds wrong, else one that passes. A check that throws, or that answers
 * what is no list of strings, fails its line with what happened. It reads the
 * bundle anew, so nothing it does changes another line of the cell.
 */
import { Verification } from "@sip/contracts"
import { evidenceOf, RecordedCall } from "@sip/corpus/report/recorded-call"
import type { CallView } from "@sip/rig"
import * as Effect from "effect/Effect"
import type { Cell, CellResult } from "./cell.js"

type Line = Verification.Verification

const OWN = { name: Verification.CASE_CHECK, source: Verification.BASE_SOURCES.rig }

/** The line of one thing wrong, a check of the store's shape so that a report reads it as any other. */
const failed = (wrong: string): Line => ({
  ...OWN,
  answer: "fail",
  message: wrong,
  detail: { anchor: Verification.CASE_CHECK, field: "*", seen: wrong, compare: "statement" }
})

const isTexts = (value: unknown): value is ReadonlyArray<string> => Array.isArray(value) && value.every((one) => typeof one === "string")

/** What a check answered in place of its list, its rejection waited for by nobody where it is a promise. */
const answerShown = (value: unknown): string => {
  if (value instanceof Promise) {
    value.catch(() => undefined)
    return "a promise"
  }
  if (Array.isArray(value)) return `a list with ${typeof value.find((one) => typeof one !== "string")} in it`
  return value === null ? "null" : typeof value
}

/** The lines `check` answers of the finished `call`. */
export const answerOf = (check: CallView.CaseCheck, call: CallView.CallView): ReadonlyArray<Line> => {
  let found: unknown
  try {
    found = check(call)
  } catch (error) {
    return [failed(`the check threw ${String(error)}`)]
  }
  if (!isTexts(found)) return [failed(`the check answered ${answerShown(found)}, not a list of strings`)]
  return found.length === 0 ? [{ ...OWN, answer: "pass" }] : found.map(failed)
}

/** The lines of the check of `result`'s case over its bundle at `bundle`; none where its case has none, or where no call was judged. */
export const linesOf = (result: CellResult<Cell>, bundle: string) => {
  const { check, id } = result.cell
  return check === undefined || result.status === "error"
    ? Effect.succeed<ReadonlyArray<Line>>([])
    : Effect.map(evidenceOf(bundle), (evidence) => answerOf(check, new RecordedCall(evidence, id)))
}
