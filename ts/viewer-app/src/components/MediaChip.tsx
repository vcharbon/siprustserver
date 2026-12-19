/**
 * A cell's media summed up as a chip beside its dot: the most a listener
 * missed at a start and the worst loss after it, toned by the worse of their
 * bands as the run page's band chips are, the summary in full its tooltip.
 * Nothing where the cell's `media` line states no summary that reads.
 */
import { mediaSummaryOf } from "@sip/contracts/media-summary"
import type { JSX } from "react"
import type { VerificationLine } from "../api.ts"
import { summaryChip } from "../replay-media.ts"

export const MediaChip = ({ lines }: { readonly lines: readonly VerificationLine[] | undefined }): JSX.Element | null => {
  const summary = mediaSummaryOf(lines ?? [])
  if (summary === undefined) return null
  const chip = summaryChip(summary)
  return <span className={`tag media-band cp-media ${chip.tone}`} title={chip.title}>{chip.label}</span>
}
