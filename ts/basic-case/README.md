# Writing a case

A case source is a TypeScript module whose default export is the cells it yields. A call of the
usual shape is a `defineBasicCase` (`src/case.ts`). Any other is written step by step on
`CallFlow` and made a cell by `defineFlow`: leg `A` is the caller's, toward the system, leg `B`
the called party's, from it. The stack writes what a message needs beyond what its step states.

- A step returns its id. A later one names it: `from` is the step it follows (the call's start
  where absent), `ms` how long after.
- `auto: true` marks what a stack sends unasked (a 100, the ACK of a final): on an `expect` it is
  recorded, never required.
- `ANSWER` is the form's SDP answer, and `REWRITE` puts the lane's own address and port in it.

```sh
export SIPRIG_PACK=<pack directory>   # its lanes run the case; reference-pack/ is one
siprig-campaign validate --sources /abs/my-case.ts
siprig-campaign run --sources /abs/my-case.ts --lanes simulated   # its store: DATABASE_URL
```

In a checkout `siprig-campaign` is `ts/siprig/node_modules/.bin/tsx ts/siprig/src/campaign-cli.ts`.
`run` exits 0 where every cell passed. It prints `PASS` or `FAIL` per cell, its failed checks and
its directory: `verdict.json` names the step that failed and what arrived, `recording/A.jsonl`
holds each message of leg `A` as it crossed the wire.

## A message the stack would not write

**Some lines of it.** An ordinary `send` with `lines`, each in place of the stack's line of that
name (a list for several, `start-line` for the first line), and `omit` for lines left out. Nothing
else is adjusted. Both take the lines the stack owns: Via, From, To, Call-ID, CSeq, Contact, Route,
Record-Route, Max-Forwards, Content-Type, Content-Length. Any other goes in the message's `headers`.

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

**All of it.** `sendRaw` with the datagram as a `sip` template. The message beside it (`{ method: "INVITE" }`, or a `status` and `cseq-method`) says what
the flow counts it as. The stack goes on from it: this call's ACK and BYE are ordinary steps. A
lane adds and rewrites nothing in it, its SDP address included.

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
- a backslash is sent as you see it, `\r` as two characters; only the one that keeps a backtick or
  a `${` in the text (`\${`) is not. One to send right before either goes in as `${"\\"}`;
- a string or a number put in with `${…}` is sent as it is;
- `bytes(0, 0xff)` puts in bytes no text holds: a zero, a lone LF, what is no UTF-8.

`lines` may be a function too: `lines: (own) => ({ Via: ... own.branch ... })`. A line cannot hold
a literal `${`: write that message whole.

## The run's values

Each is put in a template or a string with `${…}`; the run fills it in when the message leaves.

| value | from | |
| --- | --- | --- |
| `callId`, `localTag`, `remoteTag` | `flow.leg("A")` | the leg's dialog; the first two exist before its first message |
| `remoteTarget`, `routeSet` | `flow.leg("A")` | where a request in the dialog goes; `routeSet` may be empty |
| `nextCseq` | `flow.leg("A")` | the CSeq number of the leg's next request; refused while several early dialogs ring |
| `address`, `system` | `flow.leg("A")` | the `host:port` of the party, and of the system |
| `branch`, `cseq`, `header("To")` | `flow.step(invite)` | a message already sent or received, by what its step returned; a CANCEL and the ACK of a refusal take their INVITE's `branch`. `header` is the first row of that name: where several Via rows came, answer with an ordinary `send` and `lines` |
| `branch`, `bodyLength` | the argument of the datagram's or the lines' function | the message being written: a branch of its own, its body's length |

## What comes back

- `expect` takes the answer by the branch and the Call-ID of the request, by the branch alone where
  the request had no Call-ID.
- A message written beside a call the leg has (another Call-ID, say) changes nothing of that call:
  the stack acknowledges its refusal, and the ACK and BYE of its 200 are yours to write.
- Nothing came: `flow.silence(ms)` after the last step. Before it, the next step's `ms` is the
  watch: an arrival no step takes fails the run.
- `breaks: ["max-forwards"]` beside `lines`, `omit` or `sendRaw` names the RFC rules the message
  breaks on purpose. A breach left out is listed as the party's, and fails nothing.
- A message that does not read as SIP (an INVITE whose From has no tag, say) is sent all the same;
  `nextCseq` and the stack's ACK do not follow from it, and the recording says so.
- Limit: an answer that does not read as SIP ends the run by name; no `expect` takes it.

More of them: `reference-pack/calls/raw-messages.ts`. The document they compile to:
`docs/PCAP2TEST_PIVOT_V3.md` §8.1, §11.
