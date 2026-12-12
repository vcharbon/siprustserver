/**
 * THE HEADER GATE: a header row no lane rule accepts, and no declaration of
 * the system's header-delta file answers, fails its cell, whatever the
 * interpreter decided and whatever the confrontation mode.
 *
 * A header the system under test lost, moved, relayed onward or rewrote
 * against the capture is a failure of its own on every lane, unless a shared
 * rule accepts it or the system declares it (`declared`, which passes). Where
 * the gate is what refused the cell (it passed, or the bless held on every
 * other record), the cell counts {@link GATE_HIT}, which the triage store reads
 * to lead with the header rows (`@sip/contracts` `main-error.ts`). The body
 * gate (`./bad-body.ts`) is its twin.
 */
import type { CellHits } from "@sip/contracts"
import { Confrontation, MainError } from "@sip/contracts"

export const BAD_HEADER = MainError.BAD_HEADER

/** The count a cell carries where the header gate is what refused it. */
export const GATE_HIT: CellHits.Hit = { family: "bless", rule: BAD_HEADER, bucket: "fired", hits: 1 }

/** The records without the header rows no rule accepts. */
export const withoutFailingHeaders = (
  records: ReadonlyArray<Confrontation.ConfrontationRecord>
): ReadonlyArray<Confrontation.ConfrontationRecord> => {
  const failing = new Set(Confrontation.failingHeaders(records))
  return records.filter((record) => !failing.has(record))
}

/**
 * Why a cell with failing header rows fails, the earliest by the document's
 * step order (`steps`) named with the rule naming it; undefined where it has
 * none.
 */
export const badHeader = (
  records: ReadonlyArray<Confrontation.ConfrontationRecord>,
  steps: ReadonlyArray<string>
): string | undefined => {
  const failing = Confrontation.inStepOrder(Confrontation.failingHeaders(records), steps)
  const [first] = failing
  if (first === undefined) return undefined
  const at = first.step === "" ? "" : ` at ${first.step}`
  const rule = first.rule === "" ? "" : `${first.rule}: `
  return `${BAD_HEADER}: ${failing.length} header row(s) no rule accepts, first ${rule}${first.signature}${at}`
}
