# Writing a case

A case source is a TypeScript module whose default export is the cells it yields.

- **A call of the usual shape** is a `defineBasicCase` (`src/case.ts`). It states who calls whom, how long it
  rings and lasts, who hangs up, and whether the parties talk.
- **Any other call** is written step by step on `CallFlow` (`src/flow.ts`) and made a cell by `defineFlow`.
  Leg `A` is the caller's, toward the system. Leg `B` is the called party's, from it. The stack writes what
  a message needs beyond what its step states.

In a step:

- A step returns its id, and a later one names it. `from` is the step it follows (the call's start where
  absent), `ms` how long after.
- `auto: true` marks what a stack sends unasked (a 100, the ACK of a final). On an `expect` it is recorded,
  never required.
- `ANSWER` is the form's SDP answer, and `REWRITE` puts the lane's own address and port in it.
- `cseq` is stated on an `auto` step alone. The stack counts the others.

A call held past the system's keepalive interval receives an in-dialog OPTIONS, which no `basic_call`
expects. Write that call on `CallFlow`. A hold and a resume, digits and audio before the answer are in
`../reference-pack/calls/`.

## Run it

```sh
export SIPRIG_PACK=<pack directory>   # its lanes run the case; reference-pack/ is one
siprig-campaign validate --sources /abs/my-case.ts
siprig-campaign run --sources /abs/my-case.ts --lanes simulated   # its store: DATABASE_URL
```

In a checkout `siprig-campaign` is `ts/siprig/node_modules/.bin/tsx ts/siprig/src/campaign-cli.ts`.
`run` exits 0 where every cell passed. It prints `PASS` or `FAIL` per cell, its failed checks and
its directory. There, `verdict.json` names the step that failed and what arrived, and
`recording/A.jsonl` holds each message of leg `A` as it crossed the wire.

## A message the stack would not write

**Some lines of it.** An ordinary `send` with `lines`, each in place of the stack's line of that name (a
list for several, `start-line` for the first line), and `omit` for lines left out.
`../reference-pack/calls/near-raw.ts` is an OPTIONS with a wrong `Content-Length`.

**All of it.** `sendRaw` with the datagram as a `sip` template. What stands before it (`{ method: "INVITE" }`,
or a `status` and `cseq-method`) is what the flow counts it as. The stack goes on from it, so this call's ACK
and BYE are ordinary steps. `../reference-pack/calls/raw-invite.ts` is a whole call that opens so, and
`../reference-pack/calls/raw-messages.ts` holds a raw BYE, CANCEL, 486 and bytes that are no SIP.
A lane changes nothing in such a message. Where the lane adds headers to the INVITE that opens a call, to
tell the system where the called party listens for instance, put them in with `${own.laneHeaders}`, or the
call never reaches `B`.

`src/raw.ts` says how a template is read and which values of the run it can hold: the branch, the tags, the
next CSeq, an address, a header of an earlier message.

## What no `expect` says

Write a check in code for a relation between two messages, a delay, or a call seen whole. The module exports
`checks` beside its cells, by their `case` (the title). Each is a function over the finished call (`CallView`,
`../rig/src/call-view.ts`): its `legs`, its `messages`, what each party `heard`, its `ladder()`.
`../reference-pack/calls/ring-in-time.ts` reads how long a 180 took to cross.

Its line, `case-check`, stands beside the others and replaces none. A call that fails otherwise still fails.
In a session, `load` the file, since an `import` brings its cases without their checks.

## What comes back

- An answer finds its leg by the branch and the Call-ID of its request, by the branch alone where
  that had none. No `expect` says which request it is for, so keep one of a method open at a time.
- A message written beside a call the leg has, or had answered (another Call-ID, say), changes
  nothing of it. The stack acknowledges its refusal. The ACK and BYE of its 200 are yours.
- To state that nothing comes, put `flow.silence(ms)` after the last step. Earlier in the call, the next
  step's `ms` is the watch, since an arrival no step takes fails the run.
- `breaks: ["max-forwards"]` beside `lines`, `omit` or `sendRaw` names the RFC rules the message
  breaks on purpose. A breach left out is listed as the party's, and fails nothing.
- A message that does not read as SIP (an INVITE whose From has no tag, say) is sent all the same.
  `nextCseq` and the stack's ACK do not follow from it.
- An answer that does not read as SIP ends the run by name. No `expect` takes it.
- Over TCP or TLS, a case cannot send bytes that are no SIP, since they frame no message.
