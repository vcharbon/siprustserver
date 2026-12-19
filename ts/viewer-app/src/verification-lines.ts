/**
 * How the pages read verification lines and cell statuses: an answer's mark,
 * a status's tone, the key a line is filtered by (its name, its answer and its
 * mark), what a line says, the statuses in the order the pages list them, and
 * the four detail fields a line may state.
 */
import type { CellStatus, VerificationAnswer, VerificationLine } from "./api.ts"

/** Each answer's mark: `✓ pass · ✗ fail · ? not checkable · … pending · – not checked`. */
export const ANSWER_MARK: Readonly<Record<VerificationAnswer, string>> = {
  pass: "✓",
  fail: "✗",
  "not-checkable": "?",
  pending: "…",
  "not-checked": "–"
}

/** Whether `line` decides nothing: a waived, stated or informative one, or one its lane does not check. */
export const isAside = (line: Pick<VerificationLine, "answer" | "waived" | "informative" | "stated">): boolean =>
  line.waived === true || line.informative === true || line.stated === true || line.answer === "not-checked"

/** What a line says: its message, a line its lane does not check as `not checked: <the lane's reason>`. */
export const messageOf = (line: Pick<VerificationLine, "answer" | "message">): string =>
  line.answer === "not-checked" ? `not checked: ${line.message ?? "no reason stated"}` : line.message ?? ""

/** Every status, in the order the pages list them. */
export const STATUSES: readonly CellStatus[] = [
  "pass",
  "pass, with stated differences",
  "fail",
  "fail, still verifying",
  "ok so far",
  "unverified",
  "error",
  "excluded",
  "not runnable",
  "not ported"
]

/** A status's tone, as a `cp-dot` class: `pass`, `stated`, `failure`, `error`, else `none`. */
export const statusTone = (status: CellStatus): "pass" | "stated" | "failure" | "error" | "none" =>
  status === "pass"
    ? "pass"
    : status === "pass, with stated differences"
    ? "stated"
    : status === "fail" || status === "fail, still verifying"
    ? "failure"
    : status === "unverified" || status === "error"
    ? "error"
    : "none"

/**
 * An answer's tone, as a `cp-dot` class: a stated failure reads `stated`; a
 * waived or informative failure decides nothing and reads `none`.
 */
export const answerTone = (line: Pick<VerificationLine, "answer" | "waived" | "informative" | "stated">): string =>
  line.answer === "pass"
    ? "pass"
    : line.answer === "fail"
    ? line.stated === true ? "stated" : line.waived || line.informative ? "none" : "failure"
    : line.answer === "not-checkable"
    ? "error"
    : "none"

/** A line's mark, where it has one: `waived`, `stated` or `informative`. */
export const markOf = (line: Pick<VerificationLine, "waived" | "informative" | "stated">): string | undefined =>
  line.waived ? "waived" : line.stated === true ? "stated" : line.informative ? "informative" : undefined

/** The key a line is filtered by: its name and its answer, and its mark where it has one (`call fail waived`). */
export const lineKey = (line: Pick<VerificationLine, "name" | "answer" | "waived" | "informative" | "stated">): string => {
  const mark = markOf(line)
  return `${line.name} ${line.answer}${mark === undefined ? "" : ` ${mark}`}`
}

const text = (value: unknown): string | null => (typeof value === "string" ? value : null)

/** The four detail fields a line may state; null where it does not. */
export const detailOf = (line: Pick<VerificationLine, "detail">): {
  readonly step: string | null
  readonly expected: string | null
  readonly seen: string | null
  readonly side: string | null
} => ({
  step: text(line.detail?.["step"]),
  expected: text(line.detail?.["expected"]),
  seen: text(line.detail?.["seen"]),
  side: text(line.detail?.["side"])
})
