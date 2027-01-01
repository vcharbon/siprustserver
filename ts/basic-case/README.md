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
- `cseq` is stated on an `auto` step alone. The stack counts the others.

`params` of a `basic_call` says how long it rings and lasts, and who hangs up:
`{ ringsMs: 2_000, holdsMs: 30_000, ends: "callee" }`. With `planes: ["signalling", "media"]` both
parties talk while it is up, on a lane that carries media. A call held past the system's keepalive
interval receives an in-dialog OPTIONS, which no `basic_call` expects: write that call on `CallFlow`.
A hold and a resume, digits, audio before the answer: `reference-pack/calls/`.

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

**All of it.** `sendRaw` with the datagram as a `sip` template. What stands before it
(`{ method: "INVITE" }`, or a `status` and `cseq-method`) is what the flow counts it as. The stack
goes on from it: this call's ACK and BYE are ordinary steps. A lane changes nothing in it. Some
lanes add headers to the INVITE that opens a call, for instance to tell the system where the called
party listens: `own.laneHeaders` puts them in. Without it such a lane does not bring the call to `B`.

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

## What no `expect` says

A relation between two messages, a delay, a call seen whole: a check in code. The module exports
`checks` beside its cells, by their `case` (the title). Each is a function over the finished call:
its `legs`, its `messages`, what each party `heard`, its `ladder()`, never its status. It answers a
text for each thing wrong, and none is a pass.

```ts
import { type Checks, defineBasicCase } from "@sip/basic-case"

export default [
  defineBasicCase({
    title: "ring in time",
    shape: "basic_call",
    caller: "sip:alice@atlanta.example.com",
    callee: "sip:bob@biloxi.example.com",
    final: [{ field: "status", eq: 200 }],
    claims: { "call-records": { count: 1 } }
  })
]

export const checks: Checks = {
  "ring in time": (call) => {
    const ringing = call.messages.filter(({ status }) => status === 180)
    const rung = ringing.find(({ direction }) => direction === "sent")
    const heard = ringing.find(({ direction }) => direction === "received")
    if (rung === undefined || heard === undefined) return ["the ring does not reach the caller"]
    const ms = Math.round((heard.at - rung.at) * 1000)
    return ms <= 500 ? [] : [`the ring reaches the caller after ${ms} ms`]
  }
}
```

- `messages` holds each message as it crossed the wire, `sent` by a party of the test or `received`
  by it. A retransmission is one more message: `find` takes the first.
- Its line, `case-check`, stands beside the others and replaces none: a call that fails otherwise
  still fails. It runs on every lane, and never on a call that did not run.
- One that throws, or answers no list of strings, fails its line. It waits for nothing: no promise.
- A name that is no case of the module refuses the module, and so do `checks` that are no plain object.
- In a session, `load` the file: an `import` brings its cases without their checks. `checked` of a
  result has `case-check` where the check ran, and a pass prints it.
- Nothing bounds it: one that never returns holds its run, or its session, until you kill the process.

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
| `laneHeaders` | the argument of the datagram's function | the headers the lane adds to this message, each a whole line with its end: write it at the start of a header line. Nothing on a lane that adds none |

## What comes back

- An answer finds its leg by the branch and the Call-ID of its request, by the branch alone where
  that had none. No `expect` says which request it is for: keep one of a method open at a time.
- A message written beside a call the leg has, or had answered (another Call-ID, say), changes
  nothing of it: the stack acknowledges its refusal; the ACK and BYE of its 200 are yours.
- Nothing came: `flow.silence(ms)` after the last step. Before it, the next step's `ms` is the
  watch: an arrival no step takes fails the run.
- `breaks: ["max-forwards"]` beside `lines`, `omit` or `sendRaw` names the RFC rules the message
  breaks on purpose. A breach left out is listed as the party's, and fails nothing.
- A message that does not read as SIP (an INVITE whose From has no tag, say) is sent all the same;
  `nextCseq` and the stack's ACK do not follow from it.
- Limit: an answer that does not read as SIP ends the run by name; no `expect` takes it.
- Limit: over TCP or TLS, bytes that are no SIP (they frame no message) are not supported.

More of them: `reference-pack/calls/raw-messages.ts`. The document they compile to:
`docs/PCAP2TEST_PIVOT_V3.md` §8.1, §11.
