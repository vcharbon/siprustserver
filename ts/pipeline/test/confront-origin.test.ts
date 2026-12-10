/**
 * The session origin across one leg of a verbatim run: the `o=` row of a
 * description whose session the replayed endpoint opened is marked as a
 * minted origin where the replay keeps the capture's sess-id pairing and
 * version steps; a session continued under another sess-id and a relayed
 * peer's origin with shifted numbers stay unmarked rows. A rebooked run masks
 * the origin numbers and reads no ledger.
 */
import type { Body, Bundle, Flow, Pivot } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { confront } from "../src/confront.js"
import type { BodyProbe } from "../src/probe.js"
import { signature } from "../src/probe.js"

const sdp = (origin: string): string =>
  `v=0\r\n${origin}\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 6000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n`
const o = (id: number, version: number, user = "-", address = "192.0.2.10"): string =>
  `o=${user} ${id} ${version} IN IP4 ${address}`

const utf8 = new TextEncoder()
const delay = { ms: 0, from: "trigger" as Flow.Delay["from"], compressible: true, timer_linked: false }

const sdpBody = (ref: string): Body.Body => ({ ref, compare: "sdp", "content-type": "application/sdp" } as Body.Body)

const step = (id: string, leg: string, op: "send" | "expect", msg: Flow.Step["msg"], inDialog = true): Flow.Step => ({
  id,
  leg,
  op,
  in_dialog: inDialog,
  check: "record",
  msg,
  delay
})

/** The offer the endpoint opens toward leg B, then the ACK that continues it. */
const flow: ReadonlyArray<Flow.Step> = [
  step("s1", "A", "send", { method: "INVITE", body: sdpBody("resources/a.sdp") }, false),
  step("s2", "B", "expect", { method: "INVITE", body: sdpBody("resources/b1.sdp") }, false),
  step("s3", "B", "expect", { method: "ACK", body: sdpBody("resources/b2.sdp") })
]

const pivot: Pivot.PivotV3 = {
  pivot_version: 3,
  case: { id: "c", title: "t", family: "f", variant: "repro", origin: "capture", lanes: {} },
  identities: [],
  calls: [],
  endpoints: [],
  actors: [],
  legs: [],
  flow: [...flow],
  timing: { expect_budget_ms: 1000, settle_budget_ms: 1000 }
}

const verdict: Bundle.RunVerdict = { case: "c", lane: "fake", status: "ok", failures: [] }

const PEER = o(555, 555, "peer", "198.51.100.7")

const message = (
  seq: number,
  dir: "in" | "out",
  stepId: string,
  startLine: string,
  cseq: string,
  toTag: boolean,
  body: string
): Bundle.RecordedMessage => {
  const bytes = utf8.encode(body)
  const head = [
    startLine,
    `To: <sip:b@example.invalid>${toTag ? ";tag=b" : ""}`,
    `CSeq: ${cseq}`,
    "Content-Type: application/sdp",
    `Content-Length: ${bytes.length}`
  ].join("\r\n")
  return {
    seq,
    dir,
    at_us: seq * 1000,
    step: stepId,
    raw: `${head}\r\n\r\n${body}`,
    body: { content_type: "application/sdp", len: bytes.length }
  } as Bundle.RecordedMessage
}

const run = (
  replayedOffer: string,
  replayedAck: string,
  captured: { readonly offer: string; readonly ack: string } = { offer: sdp(o(1000, 1000)), ack: sdp(o(1000, 1001)) },
  media: Bundle.MediaMode = "verbatim"
): ReadonlyArray<BodyProbe> =>
  confront({
    pivot,
    verdict,
    recordings: new Map([
      ["A", [message(1, "out", "s1", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, sdp(PEER))]],
      [
        "B",
        [
          message(2, "in", "s2", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, replayedOffer),
          message(3, "in", "s3", "ACK sip:b@example.invalid SIP/2.0", "1 ACK", true, replayedAck)
        ]
      ]
    ]),
    resources: new Map([
      ["resources/a.sdp", utf8.encode(sdp(PEER))],
      ["resources/b1.sdp", utf8.encode(captured.offer)],
      ["resources/b2.sdp", utf8.encode(captured.ack)]
    ]),
    media
  }).probes.flatMap((p) => (p.probe.kind === "body" ? [p.probe] : []))

/**
 * A cell with a second leg A that also receives the endpoint's session: the
 * INVITE on B opens it, a re-INVITE on A carries what each side sent there.
 */
const acrossLegs = (
  captured: { readonly b: string; readonly a: string },
  replayed: { readonly b: string; readonly a: string }
): ReadonlyArray<BodyProbe> => {
  const flowAB: ReadonlyArray<Flow.Step> = [
    step("s2", "B", "expect", { method: "INVITE", body: sdpBody("resources/b1.sdp") }, false),
    step("s4", "A", "expect", { method: "INVITE", body: sdpBody("resources/a2.sdp") })
  ]
  return confront({
    pivot: { ...pivot, flow: [...flowAB] },
    verdict,
    recordings: new Map([
      ["A", [message(4, "in", "s4", "INVITE sip:a@example.invalid SIP/2.0", "2 INVITE", true, replayed.a)]],
      ["B", [message(2, "in", "s2", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, replayed.b)]]
    ]),
    resources: new Map([
      ["resources/b1.sdp", utf8.encode(captured.b)],
      ["resources/a2.sdp", utf8.encode(captured.a)]
    ]),
    media: "verbatim"
  }).probes.flatMap((p) => (p.probe.kind === "body" ? [p.probe] : []))
}

const rows = (probes: ReadonlyArray<BodyProbe>) =>
  probes.map((p) => ({ step: p.step, signature: signature(p), minted: p.sdp?.mintedOrigin === true }))

describe("the origin of a session the endpoint opens", () => {
  it("the opened offer and its +1 continuation are marked `session:o=` rows", () => {
    expect(rows(run(sdp(o(7, 7)), sdp(o(7, 8))))).toEqual([
      { step: "s2", signature: "body:sdp:session:o=:initial-invite", minted: true },
      { step: "s3", signature: "body:sdp:session:o=:request:ACK:in-dialog", minted: true }
    ])
  })

  it("the continuation under another sess-id at the right +1 step is an unmarked row", () => {
    expect(rows(run(sdp(o(7, 7)), sdp(o(9, 8))))).toEqual([
      { step: "s2", signature: "body:sdp:session:o=:initial-invite", minted: true },
      { step: "s3", signature: "body:sdp:session:o=:request:ACK:in-dialog", minted: false }
    ])
  })

  it("a continuation at another version step is an unmarked row", () => {
    expect(rows(run(sdp(o(7, 7)), sdp(o(7, 9))))[1]).toMatchObject({ minted: false })
  })

  it("a relayed peer origin with shifted numbers is an unmarked row", () => {
    const shifted = sdp(o(556, 556, "peer", "198.51.100.7"))
    expect(rows(run(shifted, shifted, { offer: sdp(PEER), ack: sdp(PEER) }))).toEqual([
      { step: "s2", signature: "body:sdp:session:o=:initial-invite", minted: false },
      { step: "s3", signature: "body:sdp:session:o=:request:ACK:in-dialog", minted: false }
    ])
  })

  it("where the capture minted and the replay relays the peer's origin, the row is unmarked", () => {
    expect(rows(run(sdp(PEER), sdp(o(556, 556, "peer", "198.51.100.7"))))[0]).toMatchObject({ minted: false })
  })

  it("a session the capture carries onto another leg, which the replay opens afresh there, is unmarked", () => {
    const got = rows(acrossLegs(
      { b: sdp(o(1000, 1000)), a: sdp(o(1000, 1001)) },
      { b: sdp(o(7, 7)), a: sdp(o(9, 9)) }
    ))
    expect(got).toEqual([
      { step: "s4", signature: "body:sdp:session:o=:request:INVITE:in-dialog", minted: false },
      { step: "s2", signature: "body:sdp:session:o=:initial-invite", minted: true }
    ])
  })

  it("two sessions the capture keeps apart per leg, which the replay shares at +1, are unmarked on the second", () => {
    const got = rows(acrossLegs(
      { b: sdp(o(1000, 1000)), a: sdp(o(2000, 2000)) },
      { b: sdp(o(7, 7)), a: sdp(o(7, 8)) }
    ))
    expect(got.find((r) => r.step === "s4")).toMatchObject({ minted: false })
  })

  it("a session carried across legs alike on both sides stays marked", () => {
    const got = rows(acrossLegs(
      { b: sdp(o(1000, 1000)), a: sdp(o(1000, 1001)) },
      { b: sdp(o(7, 7)), a: sdp(o(7, 8)) }
    ))
    expect(got.every((r) => r.minted)).toBe(true)
  })

  it("a session the capture carries onto another leg, which the replay continues from another sess-id at the same step, is unmarked", () => {
    // Only the cell-wide pairing decides: on leg A alone both sides open a
    // session in the same form at a step of their own.
    const got = rows(acrossLegs(
      { b: sdp(o(1000, 1000)), a: sdp(o(1000, 1001)) },
      { b: sdp(o(7, 7)), a: sdp(o(9, 10)) }
    ))
    expect(got.find((r) => r.step === "s4")).toMatchObject({ minted: false })
  })

  it("steps each side in its own order: a replay that reaches leg C before leg A stays marked", () => {
    const flowABC: ReadonlyArray<Flow.Step> = [
      step("s2", "B", "expect", { method: "INVITE", body: sdpBody("resources/b1.sdp") }, false),
      step("s4", "A", "expect", { method: "INVITE", body: sdpBody("resources/a2.sdp") }),
      step("s6", "C", "expect", { method: "INVITE", body: sdpBody("resources/c3.sdp") })
    ]
    const probes = confront({
      pivot: { ...pivot, flow: [...flowABC] },
      verdict,
      recordings: new Map([
        ["A", [message(4, "in", "s4", "INVITE sip:a@example.invalid SIP/2.0", "2 INVITE", true, sdp(o(7, 9)))]],
        ["B", [message(2, "in", "s2", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, sdp(o(7, 7)))]],
        ["C", [message(3, "in", "s6", "INVITE sip:c@example.invalid SIP/2.0", "3 INVITE", true, sdp(o(7, 8)))]]
      ]),
      resources: new Map([
        ["resources/b1.sdp", utf8.encode(sdp(o(1000, 1000)))],
        ["resources/a2.sdp", utf8.encode(sdp(o(1000, 1001)))],
        ["resources/c3.sdp", utf8.encode(sdp(o(1000, 1002)))]
      ]),
      media: "verbatim"
    }).probes.flatMap((p) => (p.probe.kind === "body" ? [p.probe] : []))
    expect(rows(probes).map((r) => [r.step, r.minted])).toEqual([["s4", true], ["s2", true], ["s6", true]])
  })

  it("the same bytes state nothing", () => {
    expect(run(sdp(o(1000, 1000)), sdp(o(1000, 1001)))).toEqual([])
  })

  it("a rebooked run masks the origin numbers and states nothing for them", () => {
    expect(run(sdp(o(7, 7)), sdp(o(9, 8)), undefined, "rebooked")).toEqual([])
  })
})

describe("a session the endpoint does not continue where the capture did", () => {
  const notContinued = (probes: ReadonlyArray<BodyProbe>) =>
    probes.map((p) => ({ step: p.step, minted: p.sdp?.mintedOrigin === true, notContinued: p.sdp?.originNotContinued === true }))

  it("the ACK opening another session on the leg is a `session:o=` row marked not continued", () => {
    expect(notContinued(run(sdp(o(7, 7)), sdp(o(9, 9, "-", "192.0.2.99"))))).toEqual([
      { step: "s2", minted: true, notContinued: false },
      { step: "s3", minted: false, notContinued: true }
    ])
  })

  it("a continuation at another version step is marked not continued", () => {
    expect(notContinued(run(sdp(o(7, 7)), sdp(o(7, 9))))[1]).toEqual({ step: "s3", minted: false, notContinued: true })
  })

  it("an unchanged description that keeps its version is no break, though the capture stepped it", () => {
    expect(notContinued(run(sdp(o(7, 7)), sdp(o(7, 7)))).some((r) => r.notContinued)).toBe(false)
  })

  it("a description that keeps its version in other bytes than the endpoint's previous one is a break, its meaning the same", () => {
    const written = (origin: string, attributes: ReadonlyArray<string>): string =>
      ["v=0", origin, "s=-", "c=IN IP4 192.0.2.10", "t=0 0", "m=audio 6000 RTP/AVP 8", ...attributes, ""].join("\r\n")
    const attributes = ["a=rtpmap:8 PCMA/8000", "a=ptime:20"]
    const captured = { offer: written(o(1000, 1000), attributes), ack: written(o(1000, 1001), attributes) }
    const offer = written(o(7, 7), attributes)
    const kept = notContinued(run(offer, written(o(7, 7), attributes), captured))
    expect(kept).toEqual([{ step: "s2", minted: true, notContinued: false }, { step: "s3", minted: false, notContinued: false }])
    for (const reformed of [["a=ptime:20", "a=rtpmap:8 PCMA/8000"], [...attributes, "a=sendrecv"]]) {
      expect(notContinued(run(offer, written(o(7, 7), reformed), captured))).toEqual([
        { step: "s2", minted: true, notContinued: false },
        { step: "s3", minted: false, notContinued: true }
      ])
    }
  })

  it("a minted continuation is never marked not continued", () => {
    expect(notContinued(run(sdp(o(7, 7)), sdp(o(7, 8)))).some((r) => r.notContinued)).toBe(false)
  })

  it("a session the replay opens afresh on another leg is no break of that leg", () => {
    const got = notContinued(acrossLegs(
      { b: sdp(o(1000, 1000)), a: sdp(o(1000, 1001)) },
      { b: sdp(o(7, 7)), a: sdp(o(9, 9)) }
    ))
    expect(got.some((r) => r.notContinued)).toBe(false)
  })

  it("a rebooked run reads no ledger and marks nothing", () => {
    expect(run(sdp(o(7, 7)), sdp(o(9, 8)), undefined, "rebooked")).toEqual([])
  })
})

describe("a relayed session whose sess-version the capture skips and ours steps by one", () => {
  const relayed = (version: number, attributes: ReadonlyArray<string>): string =>
    ["v=0", o(555, version, "peer", "198.51.100.7"), "s=-", "c=IN IP4 198.51.100.7", "t=0 0", "m=audio 6000 RTP/AVP 8", ...attributes, ""]
      .join("\r\n")
  const readings = (probes: ReadonlyArray<BodyProbe>) =>
    probes.map((p) => ({ step: p.step, line: p.sdp?.line, versionStepOne: p.sdp?.versionStepOne === true }))

  it("marks the ACK's `session:o=` row alone, the rest the same description in its bytes or in another attribute order", () => {
    const written = ["a=sendrecv", "a=rtpmap:8 PCMA/8000"]
    const inForm = ["a=rtpmap:8 PCMA/8000", "a=sendrecv"]
    const captured = { offer: relayed(555, written), ack: relayed(557, written) }
    expect(readings(run(relayed(555, written), relayed(556, written), captured))).toEqual([
      { step: "s3", line: "o=", versionStepOne: true }
    ])
    expect(readings(run(relayed(555, written), relayed(556, inForm), captured))).toEqual([
      { step: "s3", line: "o=", versionStepOne: true }
    ])
  })

  it("reads no version step where ours jumps too", () => {
    const written = ["a=sendrecv", "a=rtpmap:8 PCMA/8000"]
    const captured = { offer: relayed(555, written), ack: relayed(558, written) }
    expect(readings(run(relayed(555, written), relayed(557, written), captured))).toEqual([
      { step: "s3", line: "o=", versionStepOne: false }
    ])
  })
})

describe("a relayed session whose origin the capture breaks and the endpoint keeps", () => {
  const relayed = (version: number, address = "198.51.100.7"): string => sdp(o(555, version, "peer", address))
  const mended = (probes: ReadonlyArray<BodyProbe>) =>
    probes.map((p) => ({ step: p.step, line: p.sdp?.line, mended: p.sdp?.originBreakMended === true }))
  /** The INVITE and its ACK on leg B, the ACK's step naming early dialog `early` where given. */
  const onB = (captured: string, replayed: string, early?: string): ReadonlyArray<BodyProbe> =>
    confront({
      pivot: {
        ...pivot,
        flow: [...flow.slice(0, 2), { ...flow[2]!, ...(early === undefined ? {} : { early }) }]
      },
      verdict,
      recordings: new Map([
        ["A", [message(1, "out", "s1", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, sdp(PEER))]],
        [
          "B",
          [
            message(2, "in", "s2", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, relayed(555)),
            message(3, "in", "s3", "ACK sip:b@example.invalid SIP/2.0", "1 ACK", true, replayed)
          ]
        ]
      ]),
      resources: new Map([
        ["resources/a.sdp", utf8.encode(sdp(PEER))],
        ["resources/b1.sdp", utf8.encode(relayed(555))],
        ["resources/b2.sdp", utf8.encode(captured)]
      ]),
      media: "verbatim"
    }).probes.flatMap((p) => (p.probe.kind === "body" ? [p.probe] : []))

  it("marks the ACK's `session:o=` row where the capture moved the address and the replay kept the session", () => {
    expect(mended(onB(relayed(555, "198.51.100.99"), relayed(555)))).toEqual([{ step: "s3", line: "o=", mended: true }])
  })

  it("marks nothing where the replay stepped over the unchanged description", () => {
    expect(mended(onB(relayed(555, "198.51.100.99"), relayed(556)))).toEqual([{ step: "s3", line: "o=", mended: false }])
  })

  it("marks nothing on a leg whose steps name early dialogs", () => {
    expect(mended(onB(relayed(555, "198.51.100.99"), relayed(555), "e1"))).toEqual([{ step: "s3", line: "o=", mended: false }])
  })
})

describe("one offer the endpoint sends to sequential targets", () => {
  const LEGS = ["B", "C", "D"] as const
  /**
   * A serial search: the endpoint offers `replayed[i]` to leg `LEGS[i]`, the
   * leg refuses it 486 and the endpoint ACKs, in turn; the capture's offers
   * are `captured[i]`. Under `overlapping` every INVITE leaves before any
   * leg refuses.
   */
  const search = (
    captured: ReadonlyArray<string>,
    replayed: ReadonlyArray<string>,
    overlapping = false
  ): ReadonlyArray<BodyProbe> => {
    const legs = replayed.map((_, i) => LEGS[i]!)
    const flowSearch = legs.flatMap((leg, i) => [
      step(`s${i}i`, leg, "expect", { method: "INVITE", body: sdpBody(`resources/${leg}.sdp`) }, false),
      step(`s${i}r`, leg, "send", { status: 486 }, false),
      step(`s${i}a`, leg, "expect", { method: "ACK" }, false)
    ])
    const at = (i: number, k: number): number => (overlapping && k > 0 ? 100 : 0) + i * 10 + k + 1
    const invite = (leg: string) => `INVITE sip:${leg.toLowerCase()}@example.invalid SIP/2.0`
    return confront({
      pivot: { ...pivot, flow: [...flowSearch] },
      verdict,
      recordings: new Map(legs.map((leg, i) => [leg, [
        message(at(i, 0), "in", `s${i}i`, invite(leg), `${i + 1} INVITE`, false, replayed[i]!),
        message(at(i, 1), "out", `s${i}r`, "SIP/2.0 486 Busy Here", `${i + 1} INVITE`, true, ""),
        message(at(i, 2), "in", `s${i}a`, `ACK sip:${leg.toLowerCase()}@example.invalid SIP/2.0`, `${i + 1} ACK`, true, "")
      ]] as const)),
      resources: new Map(legs.map((leg, i) => [`resources/${leg}.sdp`, utf8.encode(captured[i]!)] as const)),
      media: "verbatim"
    }).probes.flatMap((p) => (p.probe.kind === "body" ? [p.probe] : []))
  }
  const minted = (probes: ReadonlyArray<BodyProbe>) =>
    probes.filter((p) => p.sdp?.line === "o=").map((p) => [p.step, p.sdp?.mintedOrigin === true])

  it("marks each target's offer minted where every earlier target's dialog ended before it", () => {
    const offer = sdp(o(7, 7))
    expect(minted(search([sdp(o(1000, 1000)), sdp(o(2000, 2000)), sdp(o(3000, 3000))], [offer, offer, offer])))
      .toEqual([["s0i", true], ["s1i", true], ["s2i", true]])
  })

  it("keeps the second offer unmarked where the first target's dialog was still up", () => {
    const offer = sdp(o(7, 7))
    expect(minted(search([sdp(o(1000, 1000)), sdp(o(2000, 2000))], [offer, offer], true)))
      .toEqual([["s0i", true], ["s1i", false]])
  })

  /** Where leg C's offer rides: a dialog-opening INVITE by default. */
  const OPENING = { start: "INVITE sip:c@example.invalid SIP/2.0", cseq: "1 INVITE", toTag: false } as const
  /** Leg B's offer, then `rest` on leg B, then leg C's same offer on `onC`, each against its own captured origin. */
  const thenC = (
    rest: ReadonlyArray<readonly [number, "in" | "out", string, string, boolean]>,
    onC: { readonly start: string; readonly cseq: string; readonly toTag: boolean } = OPENING
  ): ReadonlyArray<BodyProbe> => {
    const offer = sdp(o(7, 7))
    return confront({
      pivot: {
        ...pivot,
        flow: [
          step("s0i", "B", "expect", { method: "INVITE", body: sdpBody("resources/B.sdp") }, false),
          step("s1i", "C", "expect", { method: "INVITE", body: sdpBody("resources/C.sdp") }, false)
        ]
      },
      verdict,
      recordings: new Map([
        ["B", [
          message(1, "in", "s0i", "INVITE sip:b@example.invalid SIP/2.0", "1 INVITE", false, offer),
          ...rest.map(([at, dir, start, cseq, toTag], k) => message(at, dir, `b${k}`, start, cseq, toTag, ""))
        ]],
        ["C", [message(50, "in", "s1i", onC.start, onC.cseq, onC.toTag, offer)]]
      ]),
      resources: new Map([["resources/B.sdp", utf8.encode(sdp(o(1000, 1000)))], ["resources/C.sdp", utf8.encode(sdp(o(2000, 2000)))]]),
      media: "verbatim"
    }).probes.flatMap((p) => (p.probe.kind === "body" ? [p.probe] : []))
  }
  const refusedBusy = [[2, "out", "SIP/2.0 486 Busy Here", "1 INVITE", true], [3, "in", "ACK sip:b@example.invalid SIP/2.0", "1 ACK", true]] as const
  const answered = [[2, "out", "SIP/2.0 200 OK", "1 INVITE", true], [3, "in", "ACK sip:b@example.invalid SIP/2.0", "1 ACK", true]] as const

  it("marks the second target's offer where the first target's dialog ended by a BYE answered before it", () => {
    const released = [...answered, [4, "in", "BYE sip:b@example.invalid SIP/2.0", "2 BYE", true], [5, "out", "SIP/2.0 200 OK", "2 BYE", true]] as const
    expect(minted(thenC(released))).toEqual([["s0i", true], ["s1i", true]])
  })

  it("keeps the second offer unmarked where the first target's dialog only refused a re-INVITE", () => {
    const refused = [
      ...answered,
      [4, "in", "INVITE sip:b@example.invalid SIP/2.0", "2 INVITE", true],
      [5, "out", "SIP/2.0 491 Request Pending", "2 INVITE", true],
      [6, "in", "ACK sip:b@example.invalid SIP/2.0", "2 ACK", true]
    ] as const
    expect(minted(thenC(refused))).toEqual([["s0i", true], ["s1i", false]])
  })

  it("keeps the second target's offer unmarked where the first target opened a later dialog still up", () => {
    const reopened = [
      ...refusedBusy,
      [10, "in", "INVITE sip:b@example.invalid SIP/2.0", "2 INVITE", false],
      [11, "out", "SIP/2.0 200 OK", "2 INVITE", true]
    ] as const
    expect(minted(thenC(reopened))).toEqual([["s0i", true], ["s1i", false]])
  })

  it("marks the second target's offer where both dialogs the first target opened ended before it", () => {
    const both = [
      ...refusedBusy,
      [10, "in", "INVITE sip:b@example.invalid SIP/2.0", "2 INVITE", false],
      [11, "out", "SIP/2.0 486 Busy Here", "2 INVITE", true],
      [12, "in", "ACK sip:b@example.invalid SIP/2.0", "2 ACK", true]
    ] as const
    expect(minted(thenC(both))).toEqual([["s0i", true], ["s1i", true]])
  })

  it("keeps the offer unmarked where the second target receives it on a re-INVITE, not on a dialog-opening one", () => {
    const reinvite = { start: "INVITE sip:c@example.invalid SIP/2.0", cseq: "2 INVITE", toTag: true } as const
    expect(minted(thenC(refusedBusy, reinvite))).toEqual([["s0i", true], ["s1i", false]])
  })

  it("keeps the second offer unmarked where it differs from the first in any other line", () => {
    const moved = sdp(o(7, 7)).replace("m=audio 6000", "m=audio 6002")
    expect(minted(search([sdp(o(1000, 1000)), sdp(o(2000, 2000))], [sdp(o(7, 7)), moved])))
      .toEqual([["s0i", true], ["s1i", false]])
  })
})
