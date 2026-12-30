# Writing a case

A case source is a TypeScript module whose default export is the cells it yields. A call of the
usual shape is a `defineBasicCase` (`src/case.ts`). Any other is written step by step on
`CallFlow` and made a cell by `defineFlow`: leg `A` is the caller's, toward the system, leg `B`
the called party's, from it. The stack writes what a message needs beyond what its step states.

To check a source without running it: `siprig-campaign validate --sources <file>`.

## A message the stack would not write

**Some lines of it.** An ordinary `send` with `lines`, each in place of the stack's line of that
name (a list for several, `start-line` for the first line), and `omit` for lines left out. The
rest stays the stack's, and nothing else is adjusted.

```ts
import { CallFlow, defineFlow } from "@sip/basic-case"

const CALLER = "sip:alice@atlanta.example.com"
const CALLEE = "sip:bob@biloxi.example.com"

const flow = new CallFlow()
const options = flow.send("A", {
  method: "OPTIONS",
  ruri: { frozen: CALLEE },
  from: { frozen: CALLER },
  to: { frozen: CALLEE }
}, { lines: { "Content-Length": 9 }, breaks: ["content-length", "content-type"] })
flow.expect("A", { status: 400, "cseq-method": "OPTIONS" }, { from: options })

export default [
  defineFlow({
    title: "content length past the body",
    caller: CALLER,
    callee: CALLEE,
    note: "an OPTIONS stating nine bytes of a body it does not have is answered 400 (RFC 3261 §18.3)"
  }, flow, { claims: { "call-records": { count: 0 } } })
]
```

**All of it.** `sendRaw` with the datagram as a `sip` template: what the template shows is what
leaves. The message beside it (`{ method: "INVITE" }`, or a `status` and `cseq-method`) says what
the flow counts it as. The stack goes on from it: this call's ACK and BYE are ordinary steps.

```ts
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
Allow: INVITE, ACK, CANCEL, BYE, OPTIONS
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
```

In a `sip` template:

- the first line follows the backtick, and the empty line that ends the headers is written;
- each line end is a CRLF;
- `\${` is a literal `${`, and a string or a number put in with `${…}` is taken as it is;
- `bytes(0, 0xff)` puts in bytes no text holds: a zero, a lone LF, what is no UTF-8.

`lines` may be a function too: `lines: (own) => ({ Via: ... own.branch ... })`.

## The run's values

Each is put in a template or a string with `${…}`; the run fills it in when the message leaves.

| value | from | |
| --- | --- | --- |
| `callId`, `localTag`, `remoteTag` | `flow.leg("A")` | the leg's dialog; the first two exist before its first message |
| `remoteTarget`, `routeSet` | `flow.leg("A")` | where a request in the dialog goes |
| `nextCseq` | `flow.leg("A")` | the CSeq number of the leg's next request |
| `address`, `system` | `flow.leg("A")` | the `host:port` of the party, and of the system |
| `branch`, `cseq`, `header("To")` | `flow.step(invite)` | a message already sent or received, by what its step returned; a CANCEL and the ACK of a refusal take their INVITE's `branch` |
| `branch`, `bodyLength` | the argument of the datagram's or the lines' function | the message being written: a branch of its own, its body's length |

## What comes back

- `expect` takes the answer as any other, by its Via branch, whatever its Call-ID.
- Nothing came: `flow.silence(ms)` after the last step. Before it, the next step's `ms` is the
  watch: an arrival no step takes fails the run.
- `breaks: ["max-forwards"]` beside `lines`, `omit` or `sendRaw` names the RFC rules the message
  breaks on purpose. A breach left out is listed as the party's, and fails nothing.
- Limit: an answer that does not read as SIP, one that echoes no Call-ID for example, ends the run
  by name; no `expect` takes it. The upstream B2BUA sends none: it drops a request whose Via, From,
  To, Call-ID or CSeq does not read.

More of them: `reference-pack/calls/raw-messages.ts`. The document they compile to:
`docs/PCAP2TEST_PIVOT_V3.md` §8.1, §11.
