/**
 * A call's media as the page states it: each figure the flows document gives,
 * written as a value, and nothing it does not give. A figure is a measure, not
 * a verdict: only the screening's fitness carries a tone.
 */
import {
  fitnessText,
  type FlowsDocument,
  type FlowsLayout,
  type FlowsMediaFinding,
  type FlowsMediaStream,
  type MediaFitness,
  spanText,
  ssrcText,
  streamEnds
} from "@sip/viewer-core"
import type { Finding } from "./components/FindingList.tsx"

const FITNESS_TONE: Readonly<Record<MediaFitness, string>> = {
  fit: "matched",
  fit_with_notes: "extra",
  unfit: "missing"
}

/** The chip of a fitness: its words and the tone class the site's tags take. */
export const fitnessChip = (fitness: MediaFitness): { readonly label: string; readonly tone: string } => ({
  label: fitnessText(fitness),
  tone: FITNESS_TONE[fitness]
})

/** Who sends to whom, as the dialog's ends; undefined where the hop shows no initial INVITE. */
export const directionText = (stream: FlowsMediaStream): string | undefined => {
  const ends = streamEnds(stream)
  return ends === undefined ? undefined : `${ends.sender} → ${ends.receiver}`
}

/** The stream's first packet against its leg's answer, as the document states it. */
export const startText = (stream: FlowsMediaStream): string => {
  const after = stream.afterAnswerUs
  if (after === undefined) return stream.screening.startUnseen ? "start unseen" : "—"
  if (after === 0) return "at answer"
  return after > 0 ? `+${spanText(after)} after answer` : `${spanText(-after)} before answer`
}

/** A count of packets, `none` at zero. */
export const packetsText = (packets: number): string => (packets === 0 ? "none" : `${packets} pkt`)

/** The payload types a stream carried, in the order it first carried each. */
export const payloadTypesText = (stream: FlowsMediaStream): string =>
  stream.payloadTypes.length === 0 ? "none" : stream.payloadTypes.map((pt) => pt.pt).join(", ")

/** The gaps of a stream: their count and the longest. */
export const gapsText = (stream: FlowsMediaStream): string =>
  stream.gaps.length === 0
    ? "none"
    : `${stream.gaps.length} · longest ${Math.max(...stream.gaps.map((gap) => gap.silentMs))} ms`

/**
 * The calls whose media a ladder lists: the case's own first, then every other
 * call with a media section and a leg the ladder draws, so a stream on screen
 * is always one the list can open.
 */
export const mediaGroups = (
  caseGroups: readonly number[],
  document: FlowsDocument,
  layout: FlowsLayout
): readonly number[] => {
  const drawn = new Set(layout.legs.filter((leg) => leg.drawn).map((leg) => leg.legIndex))
  const onScreen = document.groups
    .filter((group) => group.media !== undefined && group.legs.some((leg) => drawn.has(leg)))
    .map((group) => group.index)
  return [...new Set([...caseGroups, ...onScreen])]
}

/** One finding kind (`<rule>/<kind>`) split at its rule. */
const splitKind = (kind: string): { readonly rule: string; readonly name: string } => {
  const slash = kind.indexOf("/")
  return slash < 0 ? { rule: kind, name: "" } : { rule: kind.slice(0, slash), name: kind.slice(slash + 1) }
}

/** The findings of a stream, one line each: rule · kind · count; the full text names the stream. */
export const streamFindings = (stream: FlowsMediaStream): readonly Finding[] =>
  stream.screening.findings.map((finding) => findingLine(finding, directionText(stream), streamName(stream)))

/** The findings counted on no stream of the call. */
export const elsewhereFindings = (findings: readonly FlowsMediaFinding[]): readonly Finding[] =>
  findings.map((finding) => findingLine(finding, "no stream", "on no stream of the call"))

const streamName = (stream: FlowsMediaStream): string =>
  `on ${stream.src} → ${stream.dst}, SSRC ${ssrcText(stream.ssrc)}, leg ${stream.legIndex} hop ${stream.hop}`

const findingLine = (finding: FlowsMediaFinding, party: string | undefined, where: string): Finding => {
  const { rule, name } = splitKind(finding.kind)
  return {
    rule,
    party,
    text: `${name === "" ? "" : `${name} · `}×${finding.count}`,
    full: `${finding.kind}: ${finding.count} ${finding.count === 1 ? "occurrence" : "occurrences"} ${where}`
  }
}
