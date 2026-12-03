/**
 * The crossed-teardown row against a model of a correct back-to-back
 * teardown, the test's own, written from RFC 3261 §15, §15.1.1, §15.1.2 and
 * §17.1.2.2, never from the facts the row reads.
 *
 * The run: one call of two or three legs. The first party's BYE leaves at a
 * drawn instant; each other party may send a BYE of its own before the
 * system's BYE reaches it. Every message takes one drawn transit between a
 * party and the system. The system handles the first BYE as it arrives: it
 * answers it 200 and sends a BYE onto every leg whose party's BYE has not
 * reached it, a second dialog of the first party's leg included; it answers
 * each later BYE 200 as it arrives (§15.1.2). Each party answers the system's
 * BYE with the final its script states.
 *
 * The document: the same call as a relaying element shows it, each BYE sent on
 * a drawn relay time after the element received the one it relays. The first
 * BYE is relayed end to end onto the partner leg, a crossing partner's BYE
 * relayed back, and each answer relayed: a party that has sent its own BYE answers the
 * relayed one 481 or 501. A third leg is torn down by the element's own BYE,
 * and a third party's crossing BYE answered 200 by the element itself. A
 * second dialog of the first party's leg is torn down by the element's own BYE
 * as the first BYE reaches it, or once every answer is relayed: a document
 * names no dialog, so a BYE onto that leg between the crossing BYE and its
 * relay is no relay the row can tell.
 *
 * The probes: the run against the document, step by step. An expect step no
 * reception took is missing; a final of another status is substituted; a
 * final no step took is extra. A reception takes the step of its own
 * transaction, its dialog's included.
 *
 * A drawn teardown is accepted: the row accepts each of its probes. A mutation
 * is refused: the row leaves one probe or more. Four mutations change the run
 * alone: the system's BYE dropped on a leg that owed one; no system BYE at
 * all; a BYE answered twice; a BYE answered with a non-2xx. Two change the
 * call, its document and its run: the partner's BYE past 64·T1 of the
 * element's BYE onto it; the BYE owed to the second dialog dropped.
 */
import type { LanePolicy } from "@sip/delta-rules/lane-lists"
import type { Classifier, Probe } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import { cellClassifierOf } from "../src/classifier.js"

const ROW = "bye-teardown-cross-answered-locally"
const POLICY: LanePolicy = { lane: "lab", accepted: new Map([[ROW, { rule: ROW }]]), knownBug: new Map() }
const SEEDS = Array.from({ length: 400 }, (_, n) => n + 1)
const T1_64_US = 32_000_000
const LATE_US = 40_000_000
const PARTY_CSEQ = 2
const SYSTEM_CSEQ = 101
const SECOND_DIALOG_CSEQ = 201

/** A seeded draw (mulberry32): the same teardowns on every run. */
const drawsOf = (seed: number) => {
  let state = seed >>> 0
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  return {
    int: (lo: number, hi: number): number => lo + Math.floor(next() * (hi - lo + 1)),
    pick: <T>(values: ReadonlyArray<T>): T => values[Math.floor(next() * values.length)]!,
    chance: (p: number): boolean => next() < p
  }
}

/** One drawn teardown. */
interface Teardown {
  readonly seed: number
  readonly legs: ReadonlyArray<string>
  readonly first: string
  readonly partner: string
  readonly third: string | undefined
  readonly transitUs: number
  /** How long the relaying element takes to send a BYE on for one it received. */
  readonly relayUs: number
  /** By leg, the instant its party's BYE leaves on the run's clock; a leg absent sends none. */
  readonly byeAtUs: ReadonlyMap<string, number>
  /** By leg, the final its party answers the relayed BYE with once it has sent its own. */
  readonly answers: ReadonlyMap<string, number>
  readonly secondDialog: "none" | "early" | "late"
  /** The partner's BYE leaves past 64·T1 of the element's BYE onto it, and answers that BYE after. */
  readonly late: boolean
}

const drawn = (seed: number): Teardown => {
  const draw = drawsOf(seed)
  const legs = draw.chance(0.5) ? ["A", "B"] : ["A", "B", "C"]
  const first = draw.pick(legs)
  const partner = draw.pick(legs.filter((leg) => leg !== first))
  const third = legs.find((leg) => leg !== first && leg !== partner)
  const transitUs = draw.int(1_000, 30_000)
  const relayUs = draw.chance(0.5) ? 0 : draw.int(1, 3 * transitUs)
  const firstAtUs = draw.int(0, 5_000_000)
  const crossingAt = () => firstAtUs + draw.int(1, 2 * transitUs - 1)
  const byeAtUs = new Map<string, number>([[first, firstAtUs]])
  if (draw.chance(0.75)) byeAtUs.set(partner, crossingAt())
  if (third !== undefined && draw.chance(0.5)) byeAtUs.set(third, crossingAt())
  const answers = new Map(legs.map((leg) => [leg, draw.pick([481, 501])] as const))
  const secondDialog = draw.chance(0.6) ? "none" : draw.pick(["early", "late"] as const)
  return { seed, legs, first, partner, third, transitUs, relayUs, byeAtUs, answers, secondDialog, late: false }
}

/** `t` with the partner's BYE past 64·T1 of the element's BYE onto it. */
const lateOf = (t: Teardown): Teardown => ({
  ...t,
  late: true,
  byeAtUs: new Map([...t.byeAtUs, [t.partner, t.byeAtUs.get(t.first)! + LATE_US]])
})

/** One message of the document, at the element's instant. */
interface Scripted {
  readonly key: string
  readonly leg: string
  readonly op: "send" | "expect"
  readonly status?: number
  readonly atUs: number
}

/** One message of the run, at the instant the leg's actor recorded it; `key` the step it takes. */
interface Ran {
  readonly key?: string
  readonly leg: string
  readonly dir: "in" | "out"
  readonly status?: number
  readonly cseq: number
  readonly atUs: number
}

/** The call as the relaying element shows it, in its own order. */
const scriptOf = (t: Teardown): ReadonlyArray<Scripted> => {
  const d = t.transitUs
  const out: Array<Scripted> = []
  const send = (key: string, leg: string, atUs: number, status?: number) =>
    out.push({ key, leg, op: "send", atUs, ...(status === undefined ? {} : { status }) })
  const expectAt = (key: string, leg: string, atUs: number, status?: number) =>
    out.push({ key, leg, op: "expect", atUs, ...(status === undefined ? {} : { status }) })
  const { first: x, partner: p, third: z } = t
  const atX = t.byeAtUs.get(x)! + d
  const relayedX = atX + t.relayUs
  const partnerAt = t.byeAtUs.get(p)
  const atP = partnerAt === undefined ? undefined : partnerAt + d
  send(`bye/${x}`, x, atX)
  expectAt(`sysbye/${p}`, p, relayedX)
  if (z !== undefined) expectAt(`sysbye/${z}`, z, relayedX)
  if (t.secondDialog === "early") {
    expectAt(`sysbye2/${x}`, x, atX)
    send(`answer2/${x}`, x, atX + 2 * d, 200)
  }
  if (atP !== undefined) {
    send(`bye/${p}`, p, atP)
    if (!t.late) expectAt(`sysbye/${x}`, x, atP + t.relayUs)
  }
  const thirdAt = z === undefined ? undefined : t.byeAtUs.get(z)
  if (z !== undefined && thirdAt !== undefined) {
    send(`bye/${z}`, z, thirdAt + d)
    expectAt(`final/${z}`, z, thirdAt + d + t.relayUs, 200)
  }
  if (t.late && atP !== undefined) {
    expectAt(`final/${x}`, x, relayedX + T1_64_US, 408)
    expectAt(`final/${p}`, p, atP + t.relayUs, 481)
    send(`answer/${p}`, p, atP + t.relayUs + 1_000, t.answers.get(p))
  } else {
    const partnerAnswer = atP === undefined ? 200 : t.answers.get(p)!
    send(`answer/${p}`, p, relayedX + 2 * d, partnerAnswer)
    expectAt(`final/${x}`, x, relayedX + 2 * d, partnerAnswer)
    if (atP !== undefined) {
      send(`answer/${x}`, x, atP + t.relayUs + 2 * d, t.answers.get(x))
      expectAt(`final/${p}`, p, atP + t.relayUs + 2 * d, t.answers.get(x))
    }
  }
  if (z !== undefined) send(`answer/${z}`, z, relayedX + 2 * d, thirdAt === undefined ? 200 : t.answers.get(z))
  if (t.secondDialog === "late") {
    const end = Math.max(...out.map((m) => m.atUs))
    expectAt(`sysbye2/${x}`, x, end + d)
    send(`answer2/${x}`, x, end + 2 * d, 200)
  }
  return out.map((m, order) => ({ m, order })).sort((a, b) => a.m.atUs - b.m.atUs || a.order - b.order).map(({ m }) => m)
}

/** The run of a correct system: each BYE answered 200, a BYE onto each leg whose party's BYE had not reached it. */
const runOf = (t: Teardown, script: ReadonlyArray<Scripted>): ReadonlyArray<Ran> => {
  const d = t.transitUs
  const scripted = (key: string) => script.find((m) => m.key === key)?.status
  const firstAt = t.byeAtUs.get(t.first)!
  const handled = firstAt + d
  const out: Array<Ran> = [
    { key: `bye/${t.first}`, leg: t.first, dir: "out", cseq: PARTY_CSEQ, atUs: firstAt },
    { key: `final/${t.first}`, leg: t.first, dir: "in", status: 200, cseq: PARTY_CSEQ, atUs: handled + d }
  ]
  for (const leg of t.legs.filter((leg) => leg !== t.first)) {
    const sent = t.byeAtUs.get(leg)
    if (sent === undefined || sent + d > handled) {
      out.push({ key: `sysbye/${leg}`, leg, dir: "in", cseq: SYSTEM_CSEQ, atUs: handled + d })
      const answeredAt = t.late && leg === t.partner ? sent! + 1_000 : handled + d + 1
      out.push({ key: `answer/${leg}`, leg, dir: "out", status: scripted(`answer/${leg}`)!, cseq: SYSTEM_CSEQ, atUs: answeredAt })
    }
    if (sent !== undefined) {
      out.push({ key: `bye/${leg}`, leg, dir: "out", cseq: PARTY_CSEQ, atUs: sent })
      out.push({ key: `final/${leg}`, leg, dir: "in", status: 200, cseq: PARTY_CSEQ, atUs: sent + 2 * d })
    }
  }
  if (t.secondDialog !== "none") {
    out.push({ key: `sysbye2/${t.first}`, leg: t.first, dir: "in", cseq: SECOND_DIALOG_CSEQ, atUs: handled + d })
    out.push({ key: `answer2/${t.first}`, leg: t.first, dir: "out", status: 200, cseq: SECOND_DIALOG_CSEQ, atUs: handled + d + 1 })
  }
  return out
}

const idsOf = (script: ReadonlyArray<Scripted>): ReadonlyMap<string, string> =>
  new Map(script.map((m, n) => [m.key, `s${n + 1}`]))

const shapeProbe = (step: string, shapeKind: Probe.ShapeProbe["shapeKind"], over: Partial<Probe.ShapeProbe> = {}): Probe.Probe =>
  ({ kind: "shape", step, shapeKind, scope: undefined, ...over })

/** The run against the document, as the confrontation states each difference. */
const probesOf = (script: ReadonlyArray<Scripted>, run: ReadonlyArray<Ran>): ReadonlyArray<Probe.Probe> => {
  const ids = idsOf(script)
  const out: Array<Probe.Probe> = []
  for (const m of script) {
    if (m.op !== "expect") continue
    const step = ids.get(m.key)!
    const took = run.find((r) => r.dir === "in" && r.key === m.key)
    if (took === undefined) {
      out.push(shapeProbe(step, { shape: "missing-message", method: m.status === undefined ? "BYE" : `${m.status}-to-BYE` }))
    } else if (m.status !== undefined && took.status !== m.status) {
      out.push(shapeProbe(step, { shape: "status-substitution", captured: m.status, observed: took.status! }, {
        scope: { kind: "response", status: took.status!, cseqMethod: "BYE" }
      }))
    }
  }
  for (const r of run) {
    if (r.dir === "in" && r.key === undefined) {
      out.push(shapeProbe("", { shape: "extra-message", method: String(r.status ?? "BYE") }, { stray: { leg: r.leg, cseq: r.cseq } }))
    }
  }
  return out
}

const contextOf = (t: Teardown, script: ReadonlyArray<Scripted>, run: ReadonlyArray<Ran>): Classifier.CaseContext => {
  const ids = idsOf(script)
  const byLeg = (dir: "in" | "out") =>
    new Map(t.legs.map((leg) => [
      leg,
      run.filter((r) => r.leg === leg && r.dir === dir).sort((a, b) => a.atUs - b.atUs).map((r): Classifier.Reception => ({
        ...(r.key === undefined ? {} : { step: ids.get(r.key)! }),
        ...(r.status === undefined ? { method: "BYE" } : { status: r.status }),
        cseqMethod: "BYE",
        cseq: r.cseq,
        atUs: r.atUs
      }))
    ] as const))
  return {
    pack: undefined,
    document: {
      unackedFinals: [],
      calls: 1,
      attempts: t.legs.filter((leg) => leg !== "A").map((leg) => ({ call: "c1", callerLeg: "A", leg, status: 200 })),
      steps: script.map((m): Classifier.DocumentStep => ({
        id: ids.get(m.key)!,
        leg: m.leg,
        op: m.op,
        ...(m.status === undefined ? { method: "BYE" } : { status: m.status, cseqMethod: "BYE" }),
        auto: false,
        optional: false,
        inDialog: true,
        atUs: m.atUs
      }))
    },
    run: {
      messages: run.length,
      legs: t.legs.length,
      legsTornDownBySystem: new Set(run.filter((r) => r.dir === "in" && r.status === undefined).map((r) => r.leg)).size,
      sentRSeqs: new Map(),
      openers: new Map(),
      receptions: byLeg("in"),
      sent: byLeg("out"),
      byeAheadOfInviteFinal: new Set()
    }
  }
}

/** The probes of a teardown's run against its document, and whether the row accepts every one. */
const judged = (t: Teardown, script: ReadonlyArray<Scripted>, run: ReadonlyArray<Ran>) => {
  const probes = probesOf(script, run)
  const classify = cellClassifierOf(POLICY)(contextOf(t, script, run))
  return { probes: probes.length, accepted: probes.every((probe) => classify(probe).class === "accepted") }
}

const labelOf = (t: Teardown): string =>
  `seed ${t.seed}: legs ${t.legs.join("")}, first ${t.first}, partner ${t.partner}, BYEs ${[...t.byeAtUs.keys()].join("")}, ` +
  `second dialog ${t.secondDialog}`

/** A mutation of a teardown: its document and run, or `undefined` where it does not apply. */
type Mutation = (t: Teardown) => { readonly script: ReadonlyArray<Scripted>; readonly run: ReadonlyArray<Ran> } | undefined

/** A mutation of the run alone, the document kept. */
const ofRun = (change: (t: Teardown, run: ReadonlyArray<Ran>, script: ReadonlyArray<Scripted>) => ReadonlyArray<Ran> | undefined): Mutation =>
(t) => {
  const script = scriptOf(t)
  const run = change(t, runOf(t, script), script)
  return run === undefined ? undefined : { script, run }
}

const without = (run: ReadonlyArray<Ran>, keys: ReadonlyArray<string>): ReadonlyArray<Ran> =>
  run.filter((r) => r.key === undefined || !keys.includes(r.key))

/** The legs whose party sent a BYE, and the final the system's answer to it takes. */
const answeredLegsOf = (t: Teardown): ReadonlyArray<string> => [...t.byeAtUs.keys()]

const MUTATIONS: ReadonlyArray<readonly [string, Mutation]> = [
  ["the system's BYE dropped on a leg that owed one", ofRun((t, run) => {
    const owed = t.legs.filter((leg) => run.some((r) => r.key === `sysbye/${leg}`))
    if (owed.length === 0) return undefined
    const leg = drawsOf(t.seed * 7).pick(owed)
    return without(run, [`sysbye/${leg}`, `answer/${leg}`])
  })],
  ["no system BYE at all", ofRun((t, run) => {
    const byes = run.filter((r) => r.dir === "in" && r.status === undefined)
    if (byes.length === 0) return undefined
    return without(run, t.legs.flatMap((leg) => [`sysbye/${leg}`, `answer/${leg}`, `sysbye2/${leg}`, `answer2/${leg}`]))
  })],
  ["a BYE answered twice", ofRun((t, run, script) => {
    const draw = drawsOf(t.seed * 11)
    const leg = draw.pick(answeredLegsOf(t))
    const key = `final/${leg}`
    const claimed = run.find((r) => r.key === key)!
    const asCaptured = draw.chance(0.5)
    const status = asCaptured ? script.find((m) => m.key === key)!.status! : 200
    const again: Ran = { leg, dir: "in", status: asCaptured ? 200 : draw.pick([200, 481, 500]), cseq: PARTY_CSEQ, atUs: claimed.atUs + 1_000 }
    return [...run.map((r) => (r === claimed ? { ...r, status } : r)), again]
  })],
  ["a BYE answered with a non-2xx final", ofRun((t, run, script) => {
    const draw = drawsOf(t.seed * 13)
    const leg = draw.pick(answeredLegsOf(t))
    const key = `final/${leg}`
    const captured = script.find((m) => m.key === key)!.status
    const status = draw.pick([403, 481, 486, 500, 501].filter((s) => s !== captured))
    return run.map((r) => (r.key === key ? { ...r, status } : r))
  })],
  ["the partner's BYE past 64·T1 of the element's BYE onto it", (t) => {
    if (!t.byeAtUs.has(t.partner)) return undefined
    const late = lateOf(t)
    const script = scriptOf(late)
    return { script, run: runOf(late, script) }
  }],
  ["the BYE owed to the second dialog dropped", ofRun((t, run) =>
    t.secondDialog === "none" ? undefined : without(run, [`sysbye2/${t.first}`, `answer2/${t.first}`]))]
]

describe("the crossed-teardown row against a correct back-to-back teardown (RFC 3261 §15, §15.1.2)", () => {
  it("accepts each drawn teardown, every probe of it", () => {
    const refused: Array<string> = []
    let crossings = 0
    for (const seed of SEEDS) {
      const t = drawn(seed)
      const script = scriptOf(t)
      const verdict = judged(t, script, runOf(t, script))
      if (verdict.probes > 0) crossings += 1
      if (!verdict.accepted) refused.push(labelOf(t))
    }
    expect(refused).toEqual([])
    expect(crossings).toBeGreaterThan(SEEDS.length / 2)
  })

  for (const [name, mutation] of MUTATIONS) {
    it(`refuses each teardown whose run shows ${name}`, () => {
      const accepted: Array<string> = []
      let applied = 0
      for (const seed of SEEDS) {
        const t = drawn(seed)
        const mutated = mutation(t)
        if (mutated === undefined) continue
        applied += 1
        if (judged(t, mutated.script, mutated.run).accepted) accepted.push(labelOf(t))
      }
      expect(applied).toBeGreaterThan(20)
      expect(accepted).toEqual([])
    })
  }
})
