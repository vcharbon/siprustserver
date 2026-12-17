/**
 * One confronted difference before classification: a header whose two sides
 * disagree under its fold, a body that differs from the one the expectation
 * states under its compare mode, or a shape the run produced that the capture
 * does not hold. A probe is a pure value — a rule that classifies one is a function
 * of the probe (plus the case-wide context), never of which capture produced
 * it — and `signature` is the stable grouping key triage collapses on:
 * independent of the capture, the values and the header casing.
 */
import type { Body } from "@sip/contracts"
import { Confrontation } from "@sip/contracts"
import { setDelta } from "./fold.js"
import type { LegPlace } from "./leg-role.js"
import { canonicalName } from "./wire.js"

/** Where in the call a confronted message sits. */
export type MsgScope =
  | { readonly kind: "initial-invite" }
  | { readonly kind: "request"; readonly method: string; readonly inDialog: boolean }
  | { readonly kind: "response"; readonly status: number; readonly cseqMethod: string }

/** The scope's signature fragment, e.g. `response:200:INVITE`. */
export const scopeText = (scope: MsgScope): string => {
  switch (scope.kind) {
    case "initial-invite":
      return "initial-invite"
    case "request":
      return scope.inDialog ? `request:${scope.method}:in-dialog` : `request:${scope.method}`
    case "response":
      return `response:${scope.status}:${scope.cseqMethod}`
  }
}

/** A non-header difference in what the run did, in the delta-record vocabulary. */
export type ShapeKind =
  | { readonly shape: "extra-message"; readonly method: string }
  | { readonly shape: "missing-message"; readonly method: string }
  | {
      readonly shape: "status-substitution"
      readonly captured: number | undefined
      readonly observed: number
    }
  | { readonly shape: "method-substitution"; readonly expected: string; readonly observed: string }
  | { readonly shape: "serviced-stray"; readonly method: string; readonly action: string }
  | { readonly shape: "alignment-lost"; readonly method: string }
  /**
   * The `100` to an INVITE the leg sent, met by that transaction's `final`
   * first (RFC 3261 §17.2.1); `afterMs` is the final's arrival from the INVITE.
   */
  | { readonly shape: "trying-omitted"; readonly final: number; readonly afterMs: number }
  /**
   * An ACK the leg received again under the CSeq of one it already received,
   * past the script; `copies` counts the leg's extra copies.
   */
  | { readonly shape: "repeated-request"; readonly method: string; readonly copies: number }
  | {
      readonly shape: "retransmission"
      readonly cseqMethod: string
      readonly captured: number
      readonly replayed: number
    }

const shapeText = (kind: ShapeKind): string => {
  switch (kind.shape) {
    case "extra-message":
      return `extra-message:${kind.method}`
    case "missing-message":
      return `missing-message:${kind.method}`
    case "status-substitution":
      return `status-substitution:${kind.captured ?? "none"}->${kind.observed}`
    case "method-substitution":
      return `method-substitution:${kind.expected}->${kind.observed}`
    case "serviced-stray":
      return `serviced-stray:${kind.method}:${kind.action}`
    case "alignment-lost":
      return `alignment-lost:${kind.method}`
    case "trying-omitted":
      return "trying-omitted"
    case "repeated-request":
      return `repeated-request:${kind.method}:${kind.copies}`
    case "retransmission":
      return `retransmission:${kind.cseqMethod}:2xx`
  }
}

/** The two value columns a shape record carries. */
export const shapeSides = (
  kind: ShapeKind
): readonly [ReadonlyArray<string>, ReadonlyArray<string>] => {
  switch (kind.shape) {
    case "retransmission":
      return [[String(kind.captured)], [String(kind.replayed)]]
    case "trying-omitted":
      return [["100"], [`${kind.final} after ${kind.afterMs} ms`]]
    default:
      return [[shapeText(kind)], []]
  }
}

/**
 * The flow step a probe was observed at — the JOIN KEY into the case context's
 * document steps, and nothing more. It is deliberately
 * outside {@link signature}: a rule that reads a step id AS A VALUE is a rule
 * about one document, which is exactly what a probe may not be. Empty where the
 * failure was attributed to no step (a stray the leg had nothing armed for).
 */
export interface ProbeSite {
  readonly step: string
  /**
   * The role of the leg the step sits on and the way the message travelled;
   * absent where the probe was attributed to no step. Outside
   * {@link signature}, like the step.
   */
  readonly leg?: LegPlace
}

export interface HeaderProbe extends ProbeSite {
  readonly kind: "header"
  /** The name as first seen on the wire; grouping and signatures canonicalize it. */
  readonly name: string
  readonly scope: MsgScope
  /** Occurrence values as each side carried them, wire order. */
  readonly captured: ReadonlyArray<string>
  readonly replayed: ReadonlyArray<string>
  /** Whether the capture shows this header reaching the replayed system. */
  readonly inbound: boolean
  /** Every inbound value, for byte-equality reads. */
  readonly inboundValues: ReadonlyArray<string>
  /**
   * Whether the RUN drove this header into the system as THIS message's relay
   * input; `undefined` when the run identified no input, so the system minted
   * the message rather than relaying one. A relay claim rests on this, never on
   * {@link inbound} alone: an `auto` step puts an identifying-headers-only
   * message on the wire, so the capture's evidence that the platform was handed
   * the header says nothing about what our system was handed.
   */
  readonly driven: boolean | undefined
  /**
   * Every value of this header THIS message's relay input carried, wire order
   * ({@link driven}); empty where the run drove none of it in.
   */
  readonly inRelayInput: ReadonlyArray<string>
  /**
   * Whether NEITHER side's message carries a body, so a header describing one
   * (RFC 3261 §20.11–§20.13, §20.24) describes nothing on either side.
   */
  readonly bodiless: boolean
  /**
   * Every value of this header an entity part of the REPLAYED message's
   * multipart body states (RFC 2046 §5.1), in body order; empty where that
   * body is no multipart. A body descriptor the replay moved off the message
   * onto the part it describes is read here.
   */
  readonly inReplayedParts: ReadonlyArray<string>
  /**
   * On a response, every value of this header the request it answers carried
   * as the run sent it (the leg's own request with the response's CSeq);
   * empty on a request, or where the run sent no such request.
   */
  readonly inAnsweredRequest: ReadonlyArray<string>
  /** Whether the REPLAYED message carries a body. */
  readonly replayedCarriesBody: boolean
}

export interface ShapeProbe extends ProbeSite {
  readonly kind: "shape"
  readonly shapeKind: ShapeKind
  readonly scope: MsgScope | undefined
  /**
   * Where a datagram no step claimed arrived: the id of the leg whose
   * recording holds it and the CSeq number it carried, as the failure states
   * them; absent on a probe a step is attributed to, and on an unreadable
   * datagram. Outside {@link signature}, like the step.
   */
  readonly stray?: { readonly leg: string; readonly cseq: number }
}

/**
 * A received body that differs from the one the expectation states, both
 * sides as the wire carried them — the fold under `compare` decided there IS
 * a difference and erased nothing from the record of it. Each side is a list
 * the way a header probe's is: under `exact` and `xml` one element, the whole
 * text; under `sdp` there is one probe per differing line key,
 * {@link BodyProbe.sdp} naming the section and the key, and each side is that
 * key's verbatim lines in wire order, one element per line (a `document` row
 * carries the whole text as its one element).
 */
export interface BodyProbe extends ProbeSite {
  readonly kind: "body"
  /** The expectation's bare `type/subtype`, lowercased, parameters stripped; the declared shape on a shape-only one. */
  readonly mediaType: string
  readonly scope: MsgScope
  readonly compare: Body.BodyCompare
  /** What the expectation states: the whole text, or the key's lines under `sdp`. */
  readonly captured: ReadonlyArray<string>
  /** What the run received: the whole text (`""` where the message carried no body), or the key's lines under `sdp`. */
  readonly replayed: ReadonlyArray<string>
  /**
   * Where in the session description the difference sits; set under `sdp`
   * only. `mintedOrigin` marks a `session:o=` row of a verbatim run whose two
   * origins read as one the replayed endpoint mints and its counterpart, and
   * `originNotContinued` one where the replay breaks RFC 3264 §8 against its
   * previous description on the leg while the capture keeps its session, and
   * `versionStepOne` one whose sess-version the capture skips where the
   * replay steps by one, and `originBreakMended` one where the capture's
   * session on the leg broke RFC 3264 §8 and the replay's keeps it
   * (`./sdporigin.ts`). The signature carries none of them.
   */
  readonly sdp?: {
    readonly section: string
    readonly line: string
    readonly mintedOrigin?: true
    readonly originNotContinued?: true
    readonly versionStepOne?: true
    readonly originBreakMended?: true
  }
}

export type Probe = HeaderProbe | ShapeProbe | BodyProbe

/** The key a case fact holds a stray under: the leg it arrived on and its CSeq number. */
export const strayKey = (stray: { readonly leg: string; readonly cseq: number }): string => `${stray.leg} ${stray.cseq}`

/** The key a case fact holds `probe` under: its step, or {@link strayKey} for a stray no step claimed. */
export const factKeyOf = (probe: Probe): string =>
  probe.step === "" && probe.kind === "shape" && probe.stray !== undefined ? strayKey(probe.stray) : probe.step

/** The stable grouping key, e.g. `header:contact:response:200:INVITE`, `body:sdp:m0:a=rtpmap:response:200:INVITE`. */
export const signature = (probe: Probe): string => {
  if (probe.kind === "header") return `header:${canonicalName(probe.name)}:${scopeText(probe.scope)}`
  if (probe.kind === "body") {
    return probe.sdp === undefined
      ? `body:${probe.mediaType}:${scopeText(probe.scope)}`
      : `${Confrontation.SDP_SIGNATURE_PREFIX}${probe.sdp.section}:${probe.sdp.line}:${scopeText(probe.scope)}`
  }
  const base = `shape:${shapeText(probe.shapeKind)}`
  return probe.scope === undefined ? base : `${base}:${scopeText(probe.scope)}`
}

/** The membership change a set-folded header probe states; empty for the rest. */
export const probeSetDelta = (
  probe: Probe
): { readonly added: ReadonlyArray<string>; readonly removed: ReadonlyArray<string> } => {
  if (probe.kind !== "header") return { added: [], removed: [] }
  return setDelta(probe.name, probe.captured, probe.replayed) ?? { added: [], removed: [] }
}
