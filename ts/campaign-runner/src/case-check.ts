/**
 * A case's check in code (ADR-0092 item 13), run in the process that judges
 * its cell over the calls the cell's bundle holds, on every lane. It answers
 * lines of its own, named `case-check`: one failing line for each thing it
 * finds wrong, else one that passes. A check that throws, or that answers
 * what is no list of strings, fails its line with what happened. It reads the
 * bundle anew, so nothing it does changes another line of the cell, and
 * nothing it answers or throws ends the run of the others.
 */
import { Verification } from "@sip/contracts"
import { evidenceOf, RecordedCall } from "@sip/corpus/report/recorded-call"
import type { CallView } from "@sip/rig"
import * as Effect from "effect/Effect"
import { inspect } from "node:util"
import type { Cell, CellResult } from "./cell.js"

type Line = Verification.Verification

const OWN = { name: Verification.CASE_CHECK, source: Verification.BASE_SOURCES.rig }

/** The control characters but the tab and the line feed. */
const CONTROL = /[\u0000-\u0008\u000b-\u001f]/g

/** `text` as a store and a report hold it: each control character as its escape, a lone surrogate replaced. */
const storable = (text: string): string => Buffer.from(text).toString().replace(CONTROL, (one) => JSON.stringify(one).slice(1, -1))

/** The line of one thing wrong, a check of the store's shape so that a report reads it as any other. */
const failed = (wrong: string): Line => {
  const seen = storable(wrong)
  return { ...OWN, answer: "fail", message: seen, detail: { anchor: Verification.CASE_CHECK, field: "*", seen, compare: "statement" } }
}

/** What a check answered in place of its list, its rejection waited for by nobody where it is a promise. */
const answerShown = (value: unknown): string => {
  if (value instanceof Promise) {
    value.catch(() => undefined)
    return "a promise"
  }
  return value === null ? "null" : typeof value
}

/** What a check threw, in words whatever it is. */
const thrownShown = (error: unknown): string => {
  try {
    return typeof error === "object" && !(error instanceof Error) ? inspect(error) : String(error)
  } catch {
    return "what no text tells"
  }
}

/** What `check` finds wrong with `call`, or why it told nothing. */
const foundBy = (check: CallView.CaseCheck, call: CallView.CallView): ReadonlyArray<string> => {
  const noList = (answered: string) => [`the check answered ${answered}, not a list of strings`]
  try {
    const answered: unknown = check(call)
    if (!Array.isArray(answered)) return noList(answerShown(answered))
    const found: ReadonlyArray<unknown> = Array.from(answered)
    const other = found.findIndex((one) => typeof one !== "string")
    return other < 0 ? found as ReadonlyArray<string> : noList(`a list with ${typeof found[other]} in it`)
  } catch (error) {
    return [`the check threw ${thrownShown(error)}`]
  }
}

/** The lines `check` answers of the finished `call`. */
export const answerOf = (check: CallView.CaseCheck, call: CallView.CallView): ReadonlyArray<Line> => {
  const found = foundBy(check, call)
  return found.length === 0 ? [{ ...OWN, answer: "pass" }] : found.map(failed)
}

/** The lines of the check of `result`'s case over its bundle at `bundle`; none where its case has none, or where no call was judged. */
export const linesOf = (result: CellResult<Cell>, bundle: string) => {
  const { check, id } = result.cell
  return check === undefined || result.status === "error"
    ? Effect.succeed<ReadonlyArray<Line>>([])
    : Effect.map(evidenceOf(bundle), (evidence) => answerOf(check, new RecordedCall(evidence, id)))
}
