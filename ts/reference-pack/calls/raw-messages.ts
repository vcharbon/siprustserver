/**
 * Messages no stack writes, sent to the system as a case writes them (`@sip/basic-case`
 * `README.md`; `near-raw.ts` and `raw-invite.ts` hold two more), and what the upstream B2BUA does
 * with each: an OPTIONS without the Max-Forwards RFC 3261 §8.1.1 requires; one without a Call-ID,
 * which no response can answer (§8.2.6.2); a BYE of a dialog the system does not hold, answered
 * 481 (§12.2.2); bytes that are no SIP; and two raw messages inside a call the stack plays, the
 * caller's CANCEL (§9.1) and the called party's 486.
 */
import { bytes, CallFlow, defineFlow, sip } from "@sip/basic-case"
import type { CompiledCell } from "@sip/rig"
import { CALLEE, CALLER, Descriptions, dial, provisional } from "./shared/call.ts"

/** How long nothing may come, in ms: past the 32 s of a transaction (64·T1, §17.1.1.2). */
const SILENCE_MS = 33_000

/** The cell of `flow`, claiming `records` call records. */
const cell = (title: string, note: string, flow: CallFlow, records: number, resources: Descriptions["resources"] = {}): CompiledCell.CompiledCell =>
  defineFlow({ title, caller: CALLER, callee: CALLEE, note }, flow, { resources, claims: { "call-records": { count: records } } })

const OPENS = { ruri: { frozen: CALLEE }, from: { frozen: CALLER }, to: { frozen: CALLEE } }

const withoutMaxForwards = (): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  const options = flow.send("A", { method: "OPTIONS", ...OPENS }, { omit: ["Max-Forwards"], breaks: ["max-forwards"] })
  flow.expect("A", { status: 400, "cseq-method": "OPTIONS" }, { from: options })
  return cell("no max forwards", "an OPTIONS without Max-Forwards", flow, 0)
}

const withoutCallId = (): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  flow.send("A", { method: "OPTIONS", ...OPENS }, { omit: ["Call-ID"] })
  flow.silence(SILENCE_MS)
  return cell("no call id", "an OPTIONS without a Call-ID, which nothing answers", flow, 0)
}

const strayBye = (): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  const a = flow.leg("A")
  const bye = flow.sendRaw("A", { method: "BYE" }, (own) => sip`BYE sip:bob@${a.system} SIP/2.0
Via: SIP/2.0/UDP ${a.address};branch=${own.branch}
Max-Forwards: 70
From: <${CALLER}>;tag=stray
To: <${CALLEE}>;tag=nobody
Call-ID: no-dialog@atlanta.example.com
CSeq: 7 BYE
Content-Length: 0

`)
  flow.expect("A", { status: 481, "cseq-method": "BYE" }, { from: bye })
  return cell("stray bye", "a BYE of a dialog the system does not hold", flow, 0)
}

const noSip = (): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  flow.sendRaw("A", { method: "INVITE" }, () => sip`${bytes(0, 0xff, 0xfe)} INVITE
not: sip

`)
  flow.silence(SILENCE_MS)
  return cell("no sip", "bytes that are no SIP message, which nothing answers", flow, 0)
}

const rawCancel = (): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  const descriptions = new Descriptions()
  const a = flow.leg("A")
  const { invite, reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
  const ringing = provisional(flow, { from: reached, ms: 20 }, 180)
  const sent = flow.step(invite)
  const cancel = flow.sendRaw("A", { method: "CANCEL" }, () => sip`CANCEL ${CALLEE} SIP/2.0
Via: SIP/2.0/UDP ${a.address};branch=${sent.branch}
Max-Forwards: 70
From: ${sent.header("From")}
To: ${sent.header("To")}
Call-ID: ${a.callId}
CSeq: ${sent.cseq} CANCEL
Content-Length: 0

`, { from: ringing.heard, ms: 200 })
  flow.expect("A", { status: 200, "cseq-method": "CANCEL" }, { from: cancel })
  const cancelled = flow.expect("B", { method: "CANCEL" }, { from: cancel })
  flow.send("B", { status: 200, reason: "OK", "cseq-method": "CANCEL" }, { from: cancelled })
  const terminated = flow.send("B", { status: 487, reason: "Request Terminated", "cseq-method": "INVITE" }, { from: cancelled })
  flow.expect("B", { method: "ACK", cseq: 1 }, { from: terminated, auto: true })
  const final = flow.expect("A", { status: 487, "cseq-method": "INVITE" }, { from: terminated })
  flow.send("A", { method: "ACK", cseq: 1 }, { from: final, auto: true })
  return cell("raw cancel", "the CANCEL of a ringing INVITE, written whole", flow, 1, descriptions.resources)
}

const rawRefusal = (): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  const descriptions = new Descriptions()
  const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
  const asked = flow.step(reached)
  const busy = flow.sendRaw("B", { status: 486, "cseq-method": "INVITE" }, () => sip`SIP/2.0 486 Busy Here
Via: ${asked.header("Via")}
From: ${asked.header("From")}
To: ${asked.header("To")};tag=${flow.leg("B").localTag}
Call-ID: ${asked.header("Call-ID")}
CSeq: ${asked.cseq} INVITE
Content-Length: 0

`, { from: reached, ms: 20 })
  flow.expect("B", { method: "ACK", cseq: 1 }, { from: busy, auto: true })
  const final = flow.expect("A", { status: 486, "cseq-method": "INVITE" }, { from: busy })
  flow.send("A", { method: "ACK", cseq: 1 }, { from: final, auto: true })
  return cell("raw refusal", "the called party's 486, written whole", flow, 1, descriptions.resources)
}

export default [withoutMaxForwards(), withoutCallId(), strayBye(), noSip(), rawCancel(), rawRefusal()]
