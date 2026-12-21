/**
 * Captures of a call through the element of `./through-element.ts` that no
 * party can replay as captured, each a step its own stack refuses to build:
 * Alice's From names a host whose top label is a bare number, which the RFC
 * 3261 §25.1 hostname grammar refuses; or the capture lost the reliable 183
 * the element relayed to Alice, so the PRACK she sent has no provisional on
 * her side to acknowledge (RFC 3262 §7.2).
 */
import type { Flows } from "@sip/contracts"
import { doc, leg, request, response } from "../../../pipeline/test/fixtures.js"
import { ALICE, BOB, ELEMENT_CALLED_SIDE, ELEMENT_CALLER_SIDE, NAMED_BOB } from "./through-element.js"

const CALL_ID = "alice-calls-bob-unsendable"

/** Alice's URI, its host a dotted name. */
const ALICE_URI = "sip:alice@atlanta.example.com"

/** Alice's URI, its host one label of digits alone: no IPv4 address, and no hostname. */
export const NUMERIC_HOST_ALICE = "sip:alice@27"

/**
 * One side's messages, `sender` its request sender on `hop`, `lag` ms after
 * Alice's, Alice's URI `from`: the INVITE, its 100, the PRACK of Bob's
 * reliable 183 where `prack`, the 200 and its ACK, then Alice's BYE.
 */
const side = (
  from: string,
  hop: number,
  sender: string,
  receiver: string,
  lag: number,
  prack: boolean
): ReadonlyArray<Flows.Msg> => {
  const call = { callId: CALL_ID, hop, fromUri: from, ruri: NAMED_BOB, fromTag: "alice-tag" }
  const trying = { callId: CALL_ID, hop, fromUri: from, toUri: NAMED_BOB, fromTag: "alice-tag" }
  const answer = { ...trying, toTag: "bob-tag" }
  const inDialog = { ...call, toTag: "bob-tag", src: sender, dst: receiver }
  return [
    request({ ...call, seq: 1, method: "INVITE", src: sender, dst: receiver, ts_ms: lag }),
    response({ ...trying, seq: 1, status: 100, reason: "Trying", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: lag + 1 }),
    ...(prack
      ? [
        request({ ...inDialog, seq: 2, method: "PRACK", ts_ms: 300 + lag, headers: ["RAck: 1 1 INVITE"] }),
        response({ ...answer, seq: 2, status: 200, reason: "OK", cseqMethod: "PRACK", src: receiver, dst: sender, ts_ms: 310 + lag })
      ]
      : []),
    response({ ...answer, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: 1_000 + lag }),
    request({ ...inDialog, seq: 1, method: "ACK", ts_ms: 1_010 + lag }),
    request({ ...inDialog, seq: 3, method: "BYE", ts_ms: 5_000 + lag }),
    response({ ...answer, seq: 3, status: 200, reason: "OK", cseqMethod: "BYE", src: receiver, dst: sender, ts_ms: 5_010 + lag })
  ]
}

/** Bob's reliable 183, on his side alone. */
const reliable183 = (from: string): Flows.Msg =>
  response({
    callId: CALL_ID,
    hop: 1,
    fromUri: from,
    toUri: NAMED_BOB,
    fromTag: "alice-tag",
    toTag: "bob-tag",
    seq: 1,
    status: 183,
    reason: "Session Progress",
    cseqMethod: "INVITE",
    src: BOB,
    dst: ELEMENT_CALLED_SIDE,
    ts_ms: 200,
    headers: ["Require: 100rel", "RSeq: 1"]
  })

/**
 * The call's flows document, Alice's URI `from`: Alice's side on hop 0, Bob's
 * on hop 1, and where `lostReliable`, Bob's reliable 183 on his side and
 * Alice's PRACK of it on both.
 */
const unsendableFlows = (from: string, lostReliable: boolean): Flows.FlowsDoc =>
  doc(
    [
      {
        ...leg(CALL_ID, [{ a: ALICE, b: ELEMENT_CALLER_SIDE }, { a: ELEMENT_CALLED_SIDE, b: BOB }], [
          ...side(from, 0, ALICE, ELEMENT_CALLER_SIDE, 0, lostReliable),
          ...side(from, 1, ELEMENT_CALLED_SIDE, BOB, 3, lostReliable),
          ...(lostReliable ? [reliable183(from)] : [])
        ].sort((a, b) => a.ts_us - b.ts_us)),
        invite: { ruri: NAMED_BOB, from_uri: from, to_uri: NAMED_BOB, cseq: 1 }
      }
    ],
    [{ legs: [0] }]
  )

/** A call whose From host is a bare number. */
export const numericHostFlows = (): Flows.FlowsDoc => unsendableFlows(NUMERIC_HOST_ALICE, false)

/** A call whose capture lost, on Alice's side, the reliable 183 she PRACKed. */
export const lostReliableFlows = (): Flows.FlowsDoc => unsendableFlows(ALICE_URI, true)
