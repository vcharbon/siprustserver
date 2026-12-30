/** The example of a case written with `CallFlow`, for a call that a basic case cannot hold: what a reduced drawn call may need (`fuzz-failures.ts`). */
import type { Example } from "@sip/session"

/** The example, run on the lane `lane`. */
export const flowExampleOn = (lane: string): Example => ({
  topic: "flow",
  title: "Write a call that defineBasicCase cannot hold with CallFlow, a message at a time: two forks ring reliably, an UPDATE goes before the answer, the later fork answers",
  code: `
import { ANSWER, callDocumentOf, CallFlow, idOf, OFFER, RESOURCES, REWRITE } from "@sip/basic-case"
type Msg = Parameters<CallFlow["send"]>[1]
const call = { title: "a later fork answers", caller: "sip:alice@atlanta.example.com", callee: "sip:bob@biloxi.example.com", note: "reliable rings, an early UPDATE" }
const flow = new CallFlow()
const sdp = (ref: string) => ({ ref, rewrite: [...REWRITE] })
const reply = (status: number, reason: string, to: string, more: Msg = {}): Msg => ({ status, reason, "cseq-method": to, ...more })
const ring = (rseq: string, more: Msg = {}) => reply(180, "Ringing", "INVITE", { ...more, headers: [{ name: "Require", value: "100rel" }, { name: "RSeq", value: rseq }] })
// Sends msg on a leg, A the caller's or B the callee's, 20 ms after the step from, and expects it on the other. fork numbers the early dialog.
const pass = (leg: "A" | "B", msg: Msg, from?: string, fork?: number) => {
  const other = leg === "A" ? "B" : "A"
  const on = (side: string) => (fork === undefined ? {} : { early: side + fork })
  const { body, headers: _, ...seen } = msg
  const sent = flow.send(leg, msg, { ...(from === undefined ? {} : { from, ms: 20 }), ...on(leg) })
  return flow.expect(other, { ...seen, ...(body === undefined ? {} : { body: { mode: "sdp-present" } }) }, { from: sent, ...on(other) })
}
const pracked = (from: string, fork: number) => pass("B", reply(200, "OK", "PRACK"), pass("A", { method: "PRACK" }, from, fork), fork)

// The call. A message left out is not sent: no ACK, no PRACK. flow.expect or flow.send alone states a message of one leg
const allow = { name: "Allow", value: "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS" }
const reached = pass("A", { method: "INVITE", ruri: { frozen: call.callee }, from: { frozen: call.caller }, to: { frozen: call.callee }, headers: [allow, { name: "Supported", value: "100rel" }], body: sdp(OFFER) })
flow.expect("A", reply(100, "Trying", "INVITE", { cseq: 1 }), { auto: true })
const first = pracked(pass("B", ring("1", { body: sdp(ANSWER) }), reached, 1), 1)
const updated = pass("B", reply(200, "OK", "UPDATE", { body: sdp(ANSWER) }), pass("A", { method: "UPDATE", body: sdp(OFFER) }, first, 1), 1)
const second = pracked(pass("B", ring("1"), updated, 2), 2)
const answered = pass("B", reply(200, "OK", "INVITE", { headers: [allow], body: sdp(ANSWER) }), second, 2)
const up = pass("A", { method: "ACK" }, answered)
pass("B", reply(200, "OK", "BYE"), pass("A", { method: "BYE" }, up))

const fork = { id: idOf(call.title), case: call.title, title: call.title, document: callDocumentOf(call, flow.steps), resources: RESOURCES, claims: { "call-records": { count: 1 } } }
const tried = yield* run(fork, { lane: "${lane}" })
print(tried, tried.results[0]?.ladder())
// To keep it, put all but the run in a file of the workspace, with: export default [fork]`
})

export * as FlowExample from "./flow-example.ts"
