/**
 * The `stack-owned` section: the values an RFC makes the sending stack's own,
 * which differ on any B2BUA replay of any capture (ADR-0062 item 5), the
 * stack's own Contact, the dialog's own addresses as the stack keeps them,
 * and the dialog's session description where the captured side broke its
 * continuity.
 */
import { bothSides, canon, itemsOf, lengthStatesBody, onlyReplayed, single, singles } from "@sip/delta-rules/header-items"
import { addrPair, paramsButTag, sameAddressButTag, sameParams, uriReplaced, urisEqual } from "@sip/delta-rules/identity"
import { legRunFacts, openedBefore, openerValue, type RunFacts, sentBefore } from "@sip/delta-rules/run-facts"
import { inDialogRequest, isRequest, onLeg, statusOf } from "@sip/delta-rules/scope"
import { inStatuses } from "@sip/delta-rules/shapes"
import {
  cseqMethodOf,
  mediaTypeApartFromBoundary,
  rackParts,
  sessIdAlone,
  sessIdOf
} from "@sip/delta-rules/value-forms"
import { type Classifier, Fold, type Probe } from "@sip/pipeline"
import type { RfcRow } from "./row.js"

/** The replay carries the header: a message it sent without one stays a finding. */
const replayCarries = (h: Probe.HeaderProbe): boolean => itemsOf(h, "replayed").length > 0

export const viaStackOwned: RfcRow = {
  id: "via-stack-owned",
  on: { kind: "header", family: ["via"] },
  rfc: "RFC 3261 §8.1.1.7",
  why:
    "The replay stack builds its own Via and branch; the captured hop chain cannot survive a " +
    "different topology. A message the replay sent with no Via stays a finding (RFC 3261 §8.1.1.7).",
  header: replayCarries
}

export const callIdStackOwned: RfcRow = {
  id: "call-id-stack-owned",
  on: { kind: "header", family: ["call-id"] },
  rfc: "RFC 3261 §8.1.1.4",
  why:
    "The replay allocates a fresh Call-ID per run; captured values would collide across runs. " +
    "A message the replay sent with no Call-ID stays a finding (RFC 3261 §8.1.1.4).",
  header: replayCarries
}

export const contentLengthStackOwned: RfcRow = {
  id: "content-length-stack-owned",
  on: { kind: "header", family: ["content-length"] },
  rfc: "RFC 3261 §20.14",
  why:
    "A Content-Length whose two sides agree on whether a body is carried (an absent length " +
    "reads 0): it is recomputed from the rendered body (RFC 3261 §20.14), whose own difference " +
    "is its body row. A body one side carries and the other does not stays visible.",
  header: (h) => {
    const captured = lengthStatesBody(h, "captured")
    return captured !== undefined && captured === lengthStatesBody(h, "replayed")
  }
}

export const multipartBoundaryStackOwned: RfcRow = {
  id: "multipart-boundary-stack-owned",
  on: { kind: "header", family: ["content-type"] },
  rfc: "RFC 2046 §5.1.1",
  why:
    "A multipart Content-Type whose sides name the same media type and parameters apart from " +
    "`boundary`: the boundary is the composing agent's choice (RFC 2046 §5.1.1) and the parts " +
    "it frames are compared by the body row. Any other parameter or type stays visible.",
  header: (h) => {
    const pair = singles(h)
    if (pair === undefined) return false
    const left = mediaTypeApartFromBoundary(pair[0])
    const right = mediaTypeApartFromBoundary(pair[1])
    return left.type.startsWith("multipart/") && left.type === right.type && left.params === right.params
  }
}

export const maxForwardsStackOwned: RfcRow = {
  id: "max-forwards-stack-owned",
  on: { kind: "header", family: ["max-forwards"] },
  rfc: "RFC 3261 §8.1.1.6",
  why:
    "Decremented per hop; the replay topology has a different hop count than the captured one. " +
    "A request the replay sent with no Max-Forwards stays a finding (RFC 3261 §8.1.1.6).",
  header: (h) => h.scope.kind === "response" || replayCarries(h)
}

export const cseqNumberStackOwned: RfcRow = {
  id: "cseq-number-stack-owned",
  on: { kind: "header", family: ["cseq"] },
  rfc: "RFC 3261 §8.1.1.5, §12.2.1.1",
  why:
    "The stack owns dialog CSeq numbering (RFC 3261 §8.1.1.5, §12.2.1.1), so a CSeq whose " +
    "method matches on both sides and whose number differs is a renumbering. A method change " +
    "stays visible.",
  header: (h) => {
    const pair = singles(h)
    const method = pair === undefined ? undefined : cseqMethodOf(pair[0])
    return method !== undefined && method === cseqMethodOf(pair![1])
  }
}

export const rseqStackOwned: RfcRow = {
  id: "rseq-stack-owned",
  on: { kind: "header", family: ["rseq"] },
  rfc: "RFC 3262 §7.1",
  why:
    "An RSeq both sides carry with a different number: RFC 3262 §7.1 numbers the reliable " +
    "provisionals of one transaction, and the a-leg transaction is the stack's, which mints " +
    "its own sequence and translates the RAck back. An RSeq the replay omits stays visible.",
  header: (h) => inStatuses(statusOf(h.scope), "1xx") && bothSides(h)
}

export const rackCseqStackOwned: RfcRow = {
  id: "rack-cseq-stack-owned",
  on: { kind: "header", family: ["rack"] },
  rfc: "RFC 3262 §7.2",
  why:
    "An RAck whose method matches and whose RSeq acknowledges the replay's own provisional, or " +
    "the one the leg's actor renumbered: RFC 3262 §7.2 composes it from the provisional's RSeq " +
    "and the stack's own CSeq. A PRACK of any other provisional stays visible.",
  header: (h, facts) => {
    const pair = singles(h)
    const a = pair === undefined ? undefined : rackParts(pair[0])
    const b = pair === undefined ? undefined : rackParts(pair[1])
    if (a === undefined || b === undefined || a.method !== b.method) return false
    const acknowledged = Number(b.rseq)
    return Number(a.rseq) === acknowledged || facts.acknowledgedRSeqAtStep.get(h.step) === acknowledged
  }
}

export const contactHostIsReplaySocket: RfcRow = {
  id: "contact-host-is-replay-socket",
  on: { kind: "header", family: ["contact"] },
  rfc: "RFC 3261 §8.1.1.8",
  why:
    "The Contact host:port is the socket the replay bound, the user part held: RFC 3261 §8.1.1.8 " +
    "makes the Contact the sending instance's own address. A 3xx's Contacts are redirect targets, " +
    "not the stack's, and stay findings.",
  header: (h) => {
    const pair = addrPair(h)
    if (pair === undefined || inStatuses(statusOf(h.scope), "3xx")) return false
    const [a, b] = pair
    return a.uri.user === b.uri.user && a.uri.host !== b.uri.host
  }
}

/**
 * Whether the one Contact `h` states on a 2xx to PRACK is the one the SUT
 * stated on the last 18x of the early dialog that 2xx rides before it: its
 * To-tag, on the leg the step rides, in the wire order the run received both.
 */
const restatesEarlyDialogContact = (h: Probe.HeaderProbe, facts: RunFacts): boolean => {
  const stated = single(h, "replayed")
  const received = legRunFacts(facts, h.step)?.received ?? []
  const at = received.findIndex((r) => r.step === h.step && r.cseqMethod === "PRACK" && inStatuses(r.status, "2xx"))
  const tag = received[at]?.toTag
  const ringing = tag === undefined ? undefined : received.slice(0, at).findLast((r) =>
    r.cseqMethod === "INVITE" && r.status !== undefined && r.status > 100 && r.status < 200 && r.toTag === tag
  )
  return stated !== undefined && ringing?.contact === stated
}

/** The SUT's own tag on a datagram it sent: a response's To, a request's From (RFC 3261 §12.1). */
const ownTag = (r: Classifier.Reception): string | undefined =>
  r.method === undefined ? r.toTag : r.from === undefined ? undefined : Fold.parseNameAddr(r.from)?.params.get("tag")

/** The methods whose request and 2xx set or refresh a dialog's remote target (RFC 3261 §12.2, RFC 3311 §5, RFC 6665 §4.4.1). */
const TARGET_METHODS: ReadonlyArray<string> = ["INVITE", "UPDATE", "SUBSCRIBE", "NOTIFY", "REFER"]

/** Whether the Contact on `r` is its dialog's remote target: on a target refresh, its 2xx, or a 1xx to INVITE. */
const statesTarget = (r: Classifier.Reception): boolean =>
  r.contact !== undefined && TARGET_METHODS.includes(r.method ?? r.cseqMethod) &&
  (r.method !== undefined || inStatuses(r.status, "2xx") || (r.cseqMethod === "INVITE" && inStatuses(r.status, "1xx")))

/**
 * Whether the one Contact `h` states on a 2xx to NOTIFY is the target the peer
 * already holds: the last one the SUT stated before it on that dialog, on the
 * leg the step rides, in the wire order the run received both.
 */
const restatesDialogContact = (h: Probe.HeaderProbe, facts: RunFacts): boolean => {
  const stated = single(h, "replayed")
  const received = legRunFacts(facts, h.step)?.received ?? []
  const at = received.findIndex((r) => r.step === h.step && r.cseqMethod === "NOTIFY" && inStatuses(r.status, "2xx"))
  const tag = received[at]?.toTag
  const held = tag === undefined ? undefined : received.slice(0, at).findLast((r) => statesTarget(r) && ownTag(r) === tag)
  return stated !== undefined && held?.contact === stated
}

export const contactAdvertisedOnLocallyAnswered: RfcRow = {
  id: "contact-advertised-on-locally-answered",
  on: { kind: "header", family: ["contact"], scope: ["BYE", "CANCEL", "PRACK", "NOTIFY", "INVITE", "ACK"] },
  rfc: "RFC 3261 §20.10, §12.2.1.2",
  why:
    "A Contact only the stack states on a 2xx to BYE or CANCEL, a 4xx-6xx INVITE final, an ACK, " +
    "or restated: its early dialog's 18x Contact on a 2xx to PRACK, the dialog's last on a 2xx to " +
    "NOTIFY. RFC 3261 §20.10 neither requires nor forbids it. A 3xx's targets and a 2xx to " +
    "INVITE or UPDATE stay out.",
  header: (h, facts) => {
    if (!onlyReplayed(h)) return false
    if (h.scope.kind !== "response") return isRequest(h.scope, "ACK")
    const { cseqMethod, status } = h.scope
    if (inStatuses(status, "2xx")) {
      return cseqMethod === "BYE" || cseqMethod === "CANCEL" ||
        (cseqMethod === "PRACK" && restatesEarlyDialogContact(h, facts.facts)) ||
        (cseqMethod === "NOTIFY" && restatesDialogContact(h, facts.facts))
    }
    return status >= 400 && cseqMethod === "INVITE"
  }
}

export const fromToTagStackOwned: RfcRow = {
  id: "from-to-tag-stack-owned",
  on: { kind: "header", family: ["from", "to"] },
  rfc: "RFC 3261 §19.3, §19.1.4",
  why:
    "Dialog tags are allocated per run (RFC 3261 §19.3); the address either side of the tag is " +
    "still compared (§19.1.4), every URI part with it: scheme, user, host, port, URI and user " +
    "parameters, and `?headers`.",
  header: (h) => {
    const pair = singles(h)
    const parsed = addrPair(h)
    if (pair === undefined || parsed === undefined) return false
    const [a, b] = parsed
    return a.params.get("tag") !== b.params.get("tag") && a.display === b.display &&
      sameParams(paramsButTag(a.params), paramsButTag(b.params)) && urisEqual(pair[0], pair[1])
  }
}

export const dialogDisplayNameDropped: RfcRow = {
  id: "dialog-display-name-dropped",
  on: { kind: "header", family: ["from", "to"] },
  rfc: "RFC 3261 §12.2.1.1",
  why:
    "On an in-dialog request, a From/To whose display name differs from the one the capture " +
    "shows: RFC 3261 §12.2.1.1 builds both from the dialog's own addresses, which carry the " +
    "display name its creating INVITE stated, on every leg role. A replay stating that address " +
    "is not this row's.",
  header: (h, { facts }) => {
    const pair = addrPair(h)
    return inDialogRequest(h.scope) && pair !== undefined && pair[0].display !== pair[1].display &&
      !restatesDialogAddress(h, facts)
  }
}

export const callerDialogAddressKept: RfcRow = {
  id: "caller-dialog-address-kept",
  on: { kind: "header", family: ["from", "to"] },
  rfc: "RFC 3261 §12.2.1.1",
  why:
    "On an in-dialog request toward the caller, a From/To whose URI the capture replaced where " +
    "the replay states her own address from the INVITE the run sent, every part but the tag: " +
    "RFC 3261 §12.2.1.1 sets both URIs from the dialog state, which the captured side broke.",
  header: (h, { facts }) => {
    const replayed = single(h, "replayed")
    const opened = openerValue(facts, h.step, canon(h.name) === "to" ? "from" : "to")
    return onLeg(h, ["caller"]) && inDialogRequest(h.scope) && uriReplaced(h) &&
      sentBefore(facts, h.step).some((s) => s.method === "INVITE") &&
      replayed !== undefined && opened !== undefined && sameAddressButTag(opened, replayed)
  }
}

/**
 * The address the dialog's own From/To states on `h`'s message: on a response,
 * the request it answers as the run sent it, else (a response to the caller's
 * INVITE) her INVITE; on an in-dialog request toward the caller, her INVITE's
 * address swapped (RFC 3261 §12.2.1.1). Undefined elsewhere.
 */
const dialogOwnAddress = (h: Probe.HeaderProbe, facts: RunFacts): string | undefined => {
  const name = canon(h.name)
  if (h.scope.kind === "response") {
    const answered = h.inAnsweredRequest.length === 1 ? h.inAnsweredRequest[0] : undefined
    if (answered !== undefined) return answered
    return onLeg(h, ["caller"]) && statusOf(h.scope, "INVITE") !== undefined ? openerValue(facts, h.step, name) : undefined
  }
  return onLeg(h, ["caller"]) && inDialogRequest(h.scope)
    ? openerValue(facts, h.step, name === "to" ? "from" : "to")
    : undefined
}

/**
 * Whether the replay states {@link dialogOwnAddress} on `h`, every part but the
 * tag, and the capture differs from it in the URI or the display name alone.
 */
const restatesDialogAddress = (h: Probe.HeaderProbe, facts: RunFacts): boolean => {
  const replayed = single(h, "replayed")
  const asked = dialogOwnAddress(h, facts)
  const pair = addrPair(h)
  return replayed !== undefined && asked !== undefined && pair !== undefined &&
    sameAddressButTag(asked, replayed) && sameParams(paramsButTag(pair[0].params), paramsButTag(pair[1].params))
}

export const responseIdentityCopiedFromRequest: RfcRow = {
  id: "response-identity-copied-from-request",
  on: { kind: "header", family: ["from", "to"] },
  rfc: "RFC 3261 §8.2.6.2, §12.2.1.1",
  why:
    "A From/To the replay states as the dialog's own, every part but the tag, the capture's " +
    "differing in URI or display name alone: a response's is its request's (RFC 3261 §8.2.6.2), " +
    "an in-dialog request's toward the caller her INVITE's swapped (§12.2.1.1).",
  header: (h, { facts }) => restatesDialogAddress(h, facts)
}

export const sdpOriginStackOwned: RfcRow = {
  id: "sdp-origin-stack-owned",
  on: { kind: "body" },
  rfc: "RFC 4566 §5.2",
  why:
    "The `o=` sess-id and sess-version of a session the replayed system opens (an offer it " +
    "composes and the descriptions after it): RFC 4566 §5.2 leaves both to the originator. Marked " +
    "only where nobody drove that origin in and each version step matches the capture's.",
  body: (b) => b.sdp?.line === "o=" && b.sdp.mintedOrigin === true
}

export const sdpSessionIdRestated: RfcRow = {
  id: "sdp-session-id-restated",
  on: { kind: "body" },
  rfc: "RFC 3264 §8",
  why:
    "An in-dialog description whose origin differs in the sess-id alone, the replay's the one " +
    "the leg's session opened with: a peer changed its sess-id mid-dialog, which RFC 3264 §8 " +
    "forbids, the capture relayed it, and the replay restates the leg's session.",
  body: (b, { facts }) => {
    const first = openedBefore(facts, b.step)?.origin
    if (b.sdp?.section !== "session" || b.sdp.line !== "o=" || !inDialogRequest(b.scope) || first === undefined) {
      return false
    }
    const [captured = "", replayed = ""] = [b.captured[0], b.replayed[0]]
    return sessIdAlone(captured, replayed) && sessIdOf(replayed) === sessIdOf(first) && sessIdOf(captured) !== sessIdOf(first)
  }
}

export const sdpVersionStepOne: RfcRow = {
  id: "sdp-version-step-one",
  on: { kind: "body" },
  rfc: "RFC 3264 §8",
  why:
    "The capture's sess-version steps by more than one on this leg, which RFC 3264 §8 forbids, " +
    "where the replay's steps by one or repeats over an unchanged description, every later one " +
    "as far from the capture's. A replay that jumps, or exceeds the capture's, stays visible.",
  body: (b) => b.sdp?.versionStepOne === true && b.sdp.line === "o="
}

export const sdpOriginBreakMended: RfcRow = {
  id: "sdp-origin-break-mended",
  on: { kind: "body" },
  rfc: "RFC 3264 §8",
  why:
    "RFC 3264 §8: the captured party broke its origin in this dialog (another identity, a lower " +
    "version, or its version over a changed description) and the capture relayed it; the replay " +
    "keeps the far party's session: +1 over a changed description, else equal, or +1 as the " +
    "captured origin relayed.",
  body: (b) => b.sdp?.originBreakMended === true && b.sdp.line === "o="
}
