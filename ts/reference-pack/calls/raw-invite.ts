/** A call whose INVITE the case writes whole, line by line; the stack answers, acknowledges and ends it. */
import { ANSWER, CallFlow, defineFlow, REWRITE, sip } from "@sip/basic-case"

const CALLER = "sip:alice@atlanta.example.com"
const CALLEE = "sip:bob@biloxi.example.com"

const flow = new CallFlow()
const a = flow.leg("A")
const invite = flow.sendRaw("A", { method: "INVITE" }, (own) => sip`INVITE ${CALLEE} SIP/2.0
Via: SIP/2.0/UDP ${a.address};branch=${own.branch}
Max-Forwards: 70
From: "\${name}" <${CALLER}>;tag=${a.localTag}
To: <${CALLEE}>
Call-ID: ${a.callId}
CSeq: ${a.nextCseq} INVITE
Contact: <sip:alice@${a.address}>
${own.laneHeaders}Allow: INVITE, ACK, CANCEL, BYE, OPTIONS
Supported:
Content-Type: application/sdp
Content-Length: ${own.bodyLength}

v=0
o=- 1 1 IN IP4 192.0.2.10
s=-
c=IN IP4 192.0.2.10
t=0 0
m=audio 49170 RTP/AVP 0
`)
flow.expect("A", { status: 100, "cseq-method": "INVITE", cseq: 1 }, { from: invite, auto: true })
const reached = flow.expect("B", { method: "INVITE", body: { mode: "sdp-present" } }, { from: invite })
const ok = flow.send("B", { status: 200, reason: "OK", "cseq-method": "INVITE", body: { ref: ANSWER, rewrite: [...REWRITE] } }, { from: reached })
const answered = flow.expect("A", { status: 200, "cseq-method": "INVITE" }, { from: ok })
const ack = flow.send("A", { method: "ACK", cseq: 1 }, { from: answered, auto: true })
const acked = flow.expect("B", { method: "ACK", cseq: 1 }, { from: ack, auto: true })
const bye = flow.send("A", { method: "BYE" }, { from: acked, ms: 200 })
const byeIn = flow.expect("B", { method: "BYE" }, { from: bye })
const byeOk = flow.send("B", { status: 200, reason: "OK", "cseq-method": "BYE" }, { from: byeIn })
flow.expect("A", { status: 200, "cseq-method": "BYE" }, { from: byeOk })

export default [
  defineFlow({
    title: "raw invite",
    caller: CALLER,
    callee: CALLEE,
    note: "an INVITE written whole, answered, then acknowledged and ended by the stack"
  }, flow, { claims: { "call-records": { count: 1 } } })
]
