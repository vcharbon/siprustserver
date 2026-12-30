/**
 * A call the caller cancels while it rings (RFC 3261 §9): Alice calls Bob, who rings; Alice
 * sends CANCEL, which the system answers 200 and carries to Bob; Bob answers the CANCEL 200 and
 * the INVITE 487 Request Terminated, the system ACKs it on leg B, and Alice receives the 487 and
 * ACKs it (§9.2, §17.1.1.3).
 *
 * Who speaks when: nobody. No party talks while the call rings, and the call is never answered,
 * so the case asks for its signalling alone: a lane that carries media plays none of it, and its
 * `planes` line says so.
 */
import { CallFlow } from "@sip/basic-case"
import { cellOf, Descriptions, dial, provisional } from "./shared/call.ts"

/** The call, cancelled once Alice heard the ringing for `ringsMs`. */
export const callerCancels = (ringsMs: number) => {
  const descriptions = new Descriptions()
  const flow = new CallFlow()
  const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
  const ringing = provisional(flow, { from: reached, ms: 20 }, 180)
  const cancel = flow.send("A", { method: "CANCEL" }, { from: ringing.heard, ms: ringsMs })
  flow.expect("A", { status: 200, reason: "OK", "cseq-method": "CANCEL" }, { from: cancel })
  const cancelled = flow.expect("B", { method: "CANCEL" }, { from: cancel })
  flow.send("B", { status: 200, reason: "OK", "cseq-method": "CANCEL" }, { from: cancelled })
  const terminated = flow.send("B", { status: 487, reason: "Request Terminated", "cseq-method": "INVITE" }, { from: cancelled })
  flow.expect("B", { method: "ACK", cseq: 1 }, { from: terminated, auto: true })
  const final = flow.expect("A", { status: 487, reason: "Request Terminated", "cseq-method": "INVITE" }, {
    from: terminated,
    checks: [{ field: "status", op: "eq", value: "487" }]
  })
  flow.send("A", { method: "ACK", cseq: 1 }, { from: final, auto: true })
  return cellOf({
    title: "caller cancels while it rings",
    note: "an INVITE the caller cancels after its 180: CANCEL answered 200 on each leg, the INVITE 487",
    flow,
    descriptions,
    talks: []
  })
}

export default [callerCancels(300)]
