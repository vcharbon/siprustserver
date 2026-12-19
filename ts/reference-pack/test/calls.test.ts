/**
 * The calls of `calls/` (`README.md`, "The calls"): each source loads as a case source
 * (`@sip/rig` `CaseSource`, which refuses a cell that does not decode or names a resource it does
 * not carry), its cells under the ids a pack names them by, each claiming the one call record of
 * its call and asking for the planes its call exercises: signalling and media where a party talks,
 * signalling alone where none does.
 *
 * Each cell plays the RFC flow its source states, step for step: the leg, the operation and the
 * message of each step, the early dialog it rides where the INVITE forked, the description it sends
 * or the body it wants, and what it checks of the message it matches (the status, the direction
 * attribute of a relayed description, RFC 3264 §5.1, and its telephone-event binding, RFC 4733
 * §7.1.1). Each stream of a talking cell names its leg, its sender, the step it starts after, its
 * packets, its talkspurts and its telephone events. Each description a cell carries is held line by
 * line, those its steps send among them.
 *
 * In the called party's calls every in-dialog request but the ACK confirming the dialog is sent on
 * the called party's leg `B` and reaches the caller's leg `A`: the BYE in the first, the
 * re-INVITE, its ACK and the BYE in the second.
 */
import { CaseSource, type CompiledCell } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

const CALLS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "calls")

/** The planes a cell asks for. */
type Planes = ReadonlyArray<"signalling" | "media">

/** A call where a party talks. */
const TALKING: Planes = ["signalling", "media"]

/** A call where no party talks. */
const SILENT: Planes = ["signalling"]

/** Each source of `calls/` and the cells it yields, in order: each cell's id and the planes it asks for. */
const SOURCES: ReadonlyArray<readonly [string, ReadonlyArray<readonly [string, Planes]>]> = [
  ["alice-calls-bob", [["alice-calls-bob", TALKING], ["alice-calls-bob-who-is-busy", SILENT]]],
  ["called-party-hangs-up", [["called-party-hangs-up", TALKING], ["called-party-hangs-up-after-offering-again", TALKING]]],
  ["caller-cancels", [["caller-cancels-while-it-rings", SILENT]]],
  ["early-media", [["early-media-bob-talks-before-he-answers", TALKING]]],
  ["forked-early-dialogs", [["forked-early-dialogs-the-ringing-fork-answers", TALKING]]],
  ["hold-and-resume", [["hold-and-resume", TALKING]]],
  ["telephone-events", [["telephone-events-both-ways", TALKING]]]
]

/** The check that a relayed description states `a=sendrecv`. */
const SENDRECV = "body regex (?m)^a=sendrecv\\r?$"

/** The check that a relayed description states `a=sendonly`. */
const SENDONLY = "body regex (?m)^a=sendonly\\r?$"

/** The check that a relayed description states `a=recvonly`. */
const RECVONLY = "body regex (?m)^a=recvonly\\r?$"

/** The check that a relayed description binds payload type 101 to telephone events. */
const EVENTS = "body regex (?m)^a=rtpmap:101 telephone-event/8000\\r?$"

/** The steps a call opens with: Alice's INVITE carrying `offer`, the system's 100, the INVITE reaching Bob, Bob's 180 reaching Alice. */
const opened = (offer: string, reached = "B expect INVITE sdp-present"): ReadonlyArray<string> => [
  `A send INVITE ${offer}`,
  "A expect 100 INVITE cseq 1",
  reached,
  "B send 180 INVITE",
  "A expect 180 INVITE"
]

/** Alice's BYE reaching Bob, answered 200 (RFC 3261 §15.1). */
const ALICE_HANGS_UP = ["A send BYE", "B expect BYE", "B send 200 BYE", "A expect 200 BYE"]

/** Bob's BYE reaching Alice, answered 200 (RFC 3261 §15.1). */
const BOB_HANGS_UP = ["B send BYE", "A expect BYE", "A send 200 BYE", "B expect 200 BYE"]

/** The 200 of the INVITE reaching Alice and both ACKs, step 7 of an opened call to step 9. */
const ANSWERED = ["A expect 200 INVITE sdp-present; status eq 200", "A send ACK cseq 1", "B expect ACK cseq 1"]

/** The four streams of a call where each party talks `talk` from its leg's answer, Alice's 200 at step 7 and Bob's ACK at step 9. */
const bothTalk = (talk: string): ReadonlyArray<string> => [
  `A peer ssrc 1 from step 7 A expect 200 INVITE: ${talk}`,
  `A sut ssrc 3 from step 7 A expect 200 INVITE: ${talk}`,
  `B peer ssrc 2 from step 9 B expect ACK cseq 1: ${talk}`,
  `B sut ssrc 4 from step 9 B expect ACK cseq 1: ${talk}`
]

/**
 * Each description the calls send, by its file, line by line (RFC 4566 §5, CRLF-ended): Alice's
 * at 192.0.2.10 port 49170, Bob's at 192.0.2.20 port 49172, the unheld fork's at 192.0.2.30 port
 * 49174; its session's version (§5.2), one PCMU stream (RFC 3551 §6), the telephone-event binding
 * at 101 where it lists events (RFC 4733 §7.1.1), and its direction (RFC 3264 §5.1).
 */
const DESCRIPTIONS: Readonly<Record<string, ReadonlyArray<string>>> = {
  "offer.sdp": ["v=0", "o=- 1 1 IN IP4 192.0.2.10", "s=-", "c=IN IP4 192.0.2.10", "t=0 0", "m=audio 49170 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", ""],
  "answer.sdp": ["v=0", "o=- 1 1 IN IP4 192.0.2.20", "s=-", "c=IN IP4 192.0.2.20", "t=0 0", "m=audio 49172 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", ""],
  "caller-v1-sendrecv.sdp": ["v=0", "o=- 1 1 IN IP4 192.0.2.10", "s=-", "c=IN IP4 192.0.2.10", "t=0 0", "m=audio 49170 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "callee-v1-sendrecv.sdp": ["v=0", "o=- 1 1 IN IP4 192.0.2.20", "s=-", "c=IN IP4 192.0.2.20", "t=0 0", "m=audio 49172 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "caller-v2-sendrecv.sdp": ["v=0", "o=- 1 2 IN IP4 192.0.2.10", "s=-", "c=IN IP4 192.0.2.10", "t=0 0", "m=audio 49170 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "callee-v2-sendrecv.sdp": ["v=0", "o=- 1 2 IN IP4 192.0.2.20", "s=-", "c=IN IP4 192.0.2.20", "t=0 0", "m=audio 49172 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "caller-v2-sendonly.sdp": ["v=0", "o=- 1 2 IN IP4 192.0.2.10", "s=-", "c=IN IP4 192.0.2.10", "t=0 0", "m=audio 49170 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendonly", ""],
  "callee-v2-recvonly.sdp": ["v=0", "o=- 1 2 IN IP4 192.0.2.20", "s=-", "c=IN IP4 192.0.2.20", "t=0 0", "m=audio 49172 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=recvonly", ""],
  "caller-v3-sendrecv.sdp": ["v=0", "o=- 1 3 IN IP4 192.0.2.10", "s=-", "c=IN IP4 192.0.2.10", "t=0 0", "m=audio 49170 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "callee-v3-sendrecv.sdp": ["v=0", "o=- 1 3 IN IP4 192.0.2.20", "s=-", "c=IN IP4 192.0.2.20", "t=0 0", "m=audio 49172 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "unheld-v1-sendrecv.sdp": ["v=0", "o=- 1 1 IN IP4 192.0.2.30", "s=-", "c=IN IP4 192.0.2.30", "t=0 0", "m=audio 49174 RTP/AVP 0", "a=rtpmap:0 PCMU/8000", "a=sendrecv", ""],
  "caller-v1-sendrecv-events.sdp": [
    "v=0",
    "o=- 1 1 IN IP4 192.0.2.10",
    "s=-",
    "c=IN IP4 192.0.2.10",
    "t=0 0",
    "m=audio 49170 RTP/AVP 0 101",
    "a=rtpmap:0 PCMU/8000",
    "a=rtpmap:101 telephone-event/8000",
    "a=fmtp:101 0-15",
    "a=sendrecv",
    ""
  ],
  "callee-v1-sendrecv-events.sdp": [
    "v=0",
    "o=- 1 1 IN IP4 192.0.2.20",
    "s=-",
    "c=IN IP4 192.0.2.20",
    "t=0 0",
    "m=audio 49172 RTP/AVP 0 101",
    "a=rtpmap:0 PCMU/8000",
    "a=rtpmap:101 telephone-event/8000",
    "a=fmtp:101 0-15",
    "a=sendrecv",
    ""
  ]
}

/** Each cell's steps and streams, as {@link stepOf} and {@link streamOf} name them, in the flow's order. */
const FLOWS: Readonly<Record<string, { readonly steps: ReadonlyArray<string>; readonly streams: ReadonlyArray<string> }>> = {
  "alice-calls-bob": {
    steps: [...opened("offer.sdp"), "B send 200 INVITE answer.sdp", ...ANSWERED, ...ALICE_HANGS_UP],
    streams: [
      "A peer ssrc 1 from step 7 A expect 200 INVITE: 30 packets 0-580 ms",
      "B peer ssrc 2 from step 9 B expect ACK cseq 1: 30 packets 0-580 ms",
      "A sut ssrc 3 from step 7 A expect 200 INVITE: 30 packets 0-580 ms",
      "B sut ssrc 4 from step 9 B expect ACK cseq 1: 30 packets 0-580 ms"
    ]
  },
  "alice-calls-bob-who-is-busy": {
    steps: [
      "A send INVITE offer.sdp",
      "A expect 100 INVITE cseq 1",
      "B expect INVITE sdp-present",
      "B send 486 INVITE",
      "B expect ACK cseq 1",
      "A expect 486 INVITE; status eq 486",
      "A send ACK cseq 1"
    ],
    streams: []
  },
  "called-party-hangs-up": {
    steps: [...opened("caller-v1-sendrecv.sdp"), "B send 200 INVITE callee-v1-sendrecv.sdp", ...ANSWERED, ...BOB_HANGS_UP],
    streams: bothTalk("30 packets 0-580 ms")
  },
  "called-party-hangs-up-after-offering-again": {
    steps: [
      ...opened("caller-v1-sendrecv.sdp"),
      "B send 200 INVITE callee-v1-sendrecv.sdp",
      ...ANSWERED,
      "B send INVITE callee-v2-sendrecv.sdp",
      "B expect 100 INVITE cseq 1",
      `A expect INVITE sdp-present; ${SENDRECV}`,
      "A send 200 INVITE caller-v2-sendrecv.sdp",
      `B expect 200 INVITE sdp-present; ${SENDRECV}`,
      "B send ACK cseq 1",
      "A expect ACK cseq 1",
      ...BOB_HANGS_UP
    ],
    streams: bothTalk("30 packets 0-580 ms")
  },
  "caller-cancels-while-it-rings": {
    steps: [
      ...opened("caller-v1-sendrecv.sdp"),
      "A send CANCEL",
      "A expect 200 CANCEL",
      "B expect CANCEL",
      "B send 200 CANCEL",
      "B send 487 INVITE",
      "B expect ACK cseq 1",
      "A expect 487 INVITE; status eq 487",
      "A send ACK cseq 1"
    ],
    streams: []
  },
  "early-media-bob-talks-before-he-answers": {
    steps: [
      "A send INVITE caller-v1-sendrecv.sdp",
      "A expect 100 INVITE cseq 1",
      "B expect INVITE sdp-present",
      "B send 183 INVITE callee-v1-sendrecv.sdp",
      "A expect 183 INVITE sdp-present",
      "B send 200 INVITE callee-v1-sendrecv.sdp",
      ...ANSWERED,
      ...ALICE_HANGS_UP
    ],
    streams: [
      "B peer ssrc 2 from step 4 B send 183 INVITE: 100 packets 0-1980 ms",
      "A sut ssrc 4 from step 5 A expect 183 INVITE: 100 packets 0-1980 ms",
      "A peer ssrc 1 from step 7 A expect 200 INVITE: 50 packets 0-980 ms",
      "B sut ssrc 3 from step 9 B expect ACK cseq 1: 50 packets 0-980 ms"
    ]
  },
  "forked-early-dialogs-the-ringing-fork-answers": {
    steps: [
      "A send INVITE caller-v1-sendrecv.sdp",
      "A expect 100 INVITE cseq 1",
      "B expect INVITE sdp-present",
      "B send 180 INVITE @f1",
      "A expect 180 INVITE @r1",
      "B send 183 INVITE @f2 unheld-v1-sendrecv.sdp",
      "A expect 183 INVITE @r2 sdp-present",
      "B send 200 INVITE @f1 callee-v1-sendrecv.sdp",
      "A expect 200 INVITE @r1 sdp-present; status eq 200",
      "A send ACK cseq 1",
      "B expect ACK cseq 1 @f1",
      ...ALICE_HANGS_UP
    ],
    streams: [
      "A peer ssrc 1 from step 9 A expect 200 INVITE @r1: 50 packets 0-980 ms",
      "A sut ssrc 3 from step 9 A expect 200 INVITE @r1: 50 packets 0-980 ms",
      "B peer ssrc 2 from step 11 B expect ACK cseq 1 @f1: 50 packets 0-980 ms",
      "B sut ssrc 4 from step 11 B expect ACK cseq 1 @f1: 50 packets 0-980 ms"
    ]
  },
  "hold-and-resume": {
    steps: [
      ...opened("caller-v1-sendrecv.sdp"),
      "B send 200 INVITE callee-v1-sendrecv.sdp",
      ...ANSWERED,
      "A send INVITE caller-v2-sendonly.sdp",
      "A expect 100 INVITE cseq 2",
      `B expect INVITE sdp-present; ${SENDONLY}`,
      "B send 200 INVITE callee-v2-recvonly.sdp",
      `A expect 200 INVITE sdp-present; ${RECVONLY}`,
      "A send ACK cseq 2",
      "B expect ACK cseq 2",
      "A send INVITE caller-v3-sendrecv.sdp",
      "A expect 100 INVITE cseq 3",
      `B expect INVITE sdp-present; ${SENDRECV}`,
      "B send 200 INVITE callee-v3-sendrecv.sdp",
      `A expect 200 INVITE sdp-present; ${SENDRECV}`,
      "A send ACK cseq 3",
      "B expect ACK cseq 3",
      ...ALICE_HANGS_UP
    ],
    streams: bothTalk("100 packets 0-1980 ms")
  },
  "telephone-events-both-ways": {
    steps: [
      ...opened("caller-v1-sendrecv-events.sdp", `B expect INVITE sdp-present; ${EVENTS}`),
      "B send 200 INVITE callee-v1-sendrecv-events.sdp",
      `A expect 200 INVITE sdp-present; status eq 200; ${EVENTS}`,
      "A send ACK cseq 1",
      "B expect ACK cseq 1",
      ...ALICE_HANGS_UP
    ],
    streams: [
      "A peer ssrc 1 from step 7 A expect 200 INVITE: 50 packets 0-980 ms, event at 300 ms of 8 packets",
      "A sut ssrc 3 from step 7 A expect 200 INVITE: 50 packets 0-980 ms, event at 600 ms of 8 packets",
      "B peer ssrc 2 from step 9 B expect ACK cseq 1: 50 packets 0-980 ms, event at 600 ms of 8 packets",
      "B sut ssrc 4 from step 9 B expect ACK cseq 1: 50 packets 0-980 ms, event at 300 ms of 8 packets"
    ]
  }
}

/** The cells of the source `name` of `calls/`, as the base loads them. */
const cellsOf = (name: string): Promise<ReadonlyArray<CompiledCell.CompiledCell>> =>
  Effect.runPromise(CaseSource.load(path.join(CALLS, `${name}.ts`)))

/** The cell `id` of the source `name` of `calls/`. */
const cellOf = async (name: string, id: string): Promise<CompiledCell.CompiledCell> => {
  const cell = (await cellsOf(name)).find((one) => one.id === id)
  if (cell === undefined) throw new Error(`${name}.ts yields no cell ${id}`)
  return cell
}

/** A node of a cell's flow. */
type FlowNode = CompiledCell.CompiledCell["document"]["flow"][number]

/** A step's leg, operation and message: its method, or its status and the method its CSeq names; the CSeq number where it states one; the early dialog it rides. */
const headOf = (node: FlowNode): string => {
  if (node.op !== "send" && node.op !== "expect") return node.op
  const { msg } = node
  return [
    node.leg,
    node.op,
    msg.method ?? `${msg.status} ${msg["cseq-method"]}`,
    ...(msg.cseq === undefined ? [] : [`cseq ${msg.cseq}`]),
    ...(node.early === undefined ? [] : [`@${node.early}`])
  ].join(" ")
}

/** A step as the listing names it: its head, the file of the description it sends or the body mode it wants, then each check it states, `<field> <op> <value>`. */
const stepOf = (node: FlowNode): string => {
  if (node.op !== "send" && node.op !== "expect") return node.op
  const body = node.msg.body
  const said = body === undefined ? [] : ["ref" in body ? [path.basename(body.ref)] : "mode" in body ? [String(body.mode)] : ["body"]].flat()
  const checks = (node.checks ?? []).map((check) => `${check.field} ${check.op} ${check.value}`)
  return [[headOf(node), ...said].join(" "), ...checks].join("; ")
}

/** A stream of a cell's media: its leg, sender and SSRC, the step it starts after by its place in `flow`, its packets, its span and its telephone events. */
const streamOf = (flow: ReadonlyArray<FlowNode>, stream: NonNullable<CompiledCell.CompiledCell["document"]["media"]>["streams"][number]): string => {
  const at = flow.findIndex((node) => node.id === stream.start.step)
  const spurts = stream.talkspurts.map((spurt) => `${spurt.from_us / 1000}-${spurt.until_us / 1000} ms`).join(", ")
  const events = (stream.telephone_events ?? []).map((event) => `, event at ${event.at_us / 1000} ms of ${event.packets} packets`).join("")
  const step = at < 0 ? `no step ${stream.start.step}` : `step ${at + 1} ${headOf(flow[at]!)}`
  return `${stream.leg} ${stream.sender} ssrc ${stream.ssrc} from ${step}: ${stream.packets} packets ${spurts}${events}`
}

describe("the calls of calls/", () => {
  for (const [name, cells] of SOURCES) {
    it(`${name}.ts yields ${cells.map(([id]) => id).join(", ")}, each claiming its call's record and asking for the planes its call exercises`, async () => {
      const loaded = await cellsOf(name)
      expect(loaded.map((cell) => cell.id)).toEqual(cells.map(([id]) => id))
      for (const [cell, [id, planes]] of loaded.map((one, i) => [one, cells[i]!] as const)) {
        expect(cell.claims, id).toEqual({ "call-records": { count: 1 } })
        expect(cell.planes ?? SILENT, id).toEqual(planes)
      }
    })
  }
})

describe("each call plays its RFC flow", () => {
  for (const [name, cells] of SOURCES) {
    for (const [id] of cells) {
      it(`${id}: its steps and its streams`, async () => {
        const cell = await cellOf(name, id)
        const expected = FLOWS[id]
        if (expected === undefined) throw new Error(`no flow stated for ${id}`)
        expect(cell.document.flow.map(stepOf)).toEqual(expected.steps)
        expect((cell.document.media?.streams ?? []).map((stream) => streamOf(cell.document.flow, stream))).toEqual(expected.streams)
      })

      it(`${id}: each description it carries, line by line, those its steps send among them`, async () => {
        const cell = await cellOf(name, id)
        const sent = (FLOWS[id]?.steps ?? []).flatMap((step) => step.match(/\S+\.sdp/g) ?? [])
        const carried = Object.fromEntries(Object.entries(cell.resources).map(([ref, text]) => [path.basename(ref), text.split("\r\n")]))
        expect(Object.keys(carried)).toEqual(expect.arrayContaining(sent))
        for (const [file, lines] of Object.entries(carried)) expect(lines, file).toEqual(DESCRIPTIONS[file])
      })
    }
  }
})

describe("the called party's calls, its own requests", () => {
  /**
   * The in-dialog requests of the cell `id` but the ACK confirming the dialog, each as
   * `<leg> <op> <method>`, in the flow's order.
   */
  const inDialogRequestsOf = async (id: string): Promise<ReadonlyArray<string>> =>
    (await cellOf("called-party-hangs-up", id)).document.flow.flatMap((node) =>
      (node.op === "send" || node.op === "expect") && node.in_dialog === true && node.confirms_dialog !== true && node.msg.method !== undefined
        ? [`${node.leg} ${node.op} ${node.msg.method}`]
        : []
    )

  it("sends the BYE on the called party's leg, reaching the caller", async () => {
    expect(await inDialogRequestsOf("called-party-hangs-up")).toEqual(["B send BYE", "A expect BYE"])
  })

  it("sends the re-INVITE, its ACK and the BYE on the called party's leg, each reaching the caller", async () => {
    expect(await inDialogRequestsOf("called-party-hangs-up-after-offering-again")).toEqual([
      "B send INVITE",
      "A expect INVITE",
      "B send ACK",
      "A expect ACK",
      "B send BYE",
      "A expect BYE"
    ])
  })
})
