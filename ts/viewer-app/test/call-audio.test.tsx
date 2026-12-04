/**
 * A call's player: which streams it plays, where each file stands on the
 * run's clock and on which side it is heard, and what Web Audio is asked:
 * each file started at its place through its side's pan, paused by
 * suspending the context, moved on a seek, stopped at its span's end; a
 * file the site does not serve marks its stream `no file` and the call plays
 * without it. A report with no kept file has no player, and its ladder's pane
 * is the one it always was.
 */
import type { LadderLayout } from "@sip/viewer-core"
import type { JSX } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { type CallAudioPlan, callAudioPlan, cellAudioHref, runAudioHref, schedule, sidesOf } from "../src/call-audio.ts"
import { CallPlayback, type ContextLike, type PlaybackDeps } from "../src/call-playback.ts"
import { cellLadder } from "../src/cell-ladder.ts"
import { useCallPlayer } from "../src/components/CallPlayer.tsx"
import { LadderPane } from "../src/components/LadderPane.tsx"

const line = (seq: number, dir: "in" | "out", atUs: number, step: string, msg: Record<string, unknown>): string =>
  JSON.stringify({ seq, dir, at_us: atUs, step, msg })

/** Alice's leg A gets its 200 at 30 ms (s2); Bob's leg B sends it at 29 ms (s4). */
const RECORDING = {
  A: [line(1, "out", 0, "s1", { method: "INVITE" }), line(2, "in", 30_000, "s2", { status: 200, reason: "OK", "cseq-method": "INVITE" })].join("\n"),
  B: [line(1, "in", 1_000, "s3", { method: "INVITE" }), line(2, "out", 29_000, "s4", { status: 200, reason: "OK", "cseq-method": "INVITE" })].join("\n")
}

/** Alice's stream due 20 ms after her 200, Bob's 10 ms after his. */
const PIVOT = {
  media: {
    streams: [
      { leg: "A", sender: "peer", start: { step: "s2", after_us: 20_000 } },
      { leg: "B", sender: "peer", start: { step: "s4", after_us: 10_000 } }
    ]
  }
}

const figures = (stream: number, from: string, to: string, audio?: Record<string, unknown>) => ({
  stream,
  from_leg: from,
  to_leg: to,
  played: true,
  sent: 30,
  counted: 30,
  heard: 30,
  waited_ms: 0,
  cut_ms: 0,
  cut: "normal",
  lost_ms: 0,
  lost: "normal",
  first_sent_ms: 1,
  first_heard_ms: 2,
  last_sent_ms: 582,
  ...(audio === undefined ? {} : { audio })
})

const kept = (stream: number, samples: number) => ({
  file: `media/stream-${stream}.wav`,
  starts_after_due_ms: 1,
  samples,
  rate: 8000
})

/** Alice's stream kept for 1 s, Bob's for 0.5 s. */
const report = (overrides: Record<string, unknown> = {}, audio = true) => ({
  mode: "shape",
  audio: "synthetic",
  figures: {
    legs: [],
    streams: [
      figures(0, "A", "B", audio ? kept(0, 8000) : undefined),
      figures(1, "B", "A", audio ? kept(1, 4000) : undefined)
    ]
  },
  findings: [],
  hops: [],
  ...overrides
})

/** The legs as the document states them: Alice dials out on A, Bob is dialled in on B. */
const LEGS = [{ id: "A", actor: "alice", dir: "out" as const }, { id: "B", actor: "bob", dir: "in" as const }]

const planOf = (media: unknown, href = (stream: number) => cellAudioHref("cap.pcap", "run12", "cell 1", stream)) => {
  const ladder = cellLadder({ recording: RECORDING, pivot: PIVOT, media }, "cell-1")
  return { layout: ladder.layout, plan: callAudioPlan(ladder.layout, ladder.recording.messages, ladder.media, sidesOf(LEGS, []), href) }
}

describe("a call's player", () => {
  it("plays each stream with a kept file at its due instant plus its offset, heard by the caller left and the callee right", () => {
    const { layout, plan } = planOf(report())
    expect(plan?.streams.map(({ stream, href, fromUs, toUs, side }) => ({ stream, href, fromUs, toUs, side }))).toEqual([
      { stream: 0, href: "/api/triage/cap.pcap/cells/run12/cell%201/audio/0", fromUs: 51_000, toUs: 1_051_000, side: "right" },
      { stream: 1, href: "/api/triage/cap.pcap/cells/run12/cell%201/audio/1", fromUs: 40_000, toUs: 540_000, side: "left" }
    ])
    expect([plan?.fromUs, plan?.toUs]).toEqual([40_000, 1_051_000])
    const start = layout.media?.rows.find((row) => row.id === "run:s0:start")
    expect(plan?.streams[0]?.y).toBe(start?.y)
    expect(plan?.streams[0]?.x).toBeGreaterThan(Math.max(start?.x1 ?? 0, start?.x2 ?? 0))
  })

  it("has none where the report keeps no file, or is not of the shape mode and the synthetic audio", () => {
    expect(planOf(report({}, false)).plan).toBeUndefined()
    expect(planOf(report({ audio: "captured" })).plan).toBeUndefined()
    expect(planOf(report({ mode: "exact" })).plan).toBeUndefined()
    expect(planOf(undefined).plan).toBeUndefined()
  })

  it("serves a run's file under the run's own id", () => {
    expect(planOf(report(), (stream) => runAudioHref("replays~basic call", stream)).plan?.streams[1]?.href)
      .toBe("/api/runs/replays~basic%20call/audio/1")
  })

  it("hears a party neither the caller nor the callee in the centre, and with no document reads the recording's legs in order", () => {
    const three = sidesOf([...LEGS, { id: "C", actor: "carol", dir: "in" }], [])
    expect(["A", "B", "C", undefined].map(three)).toEqual(["left", "right", "centre", "centre"])
    expect(["A", "B", "C"].map(sidesOf([], ["A", "B", "C"]))).toEqual(["left", "right", "centre"])
  })
})

describe("a stream's schedule", () => {
  const streams = [{ stream: 0, fromUs: 1_000_000, toUs: 2_000_000 }, { stream: 1, fromUs: 0, toUs: 500_000 }]

  it("starts a stream still to come after its delay, one under way at its offset, and leaves one over out", () => {
    expect(schedule(streams, 0)).toEqual([
      { stream: 0, delaySec: 1, offsetSec: 0 },
      { stream: 1, delaySec: 0, offsetSec: 0 }
    ])
    expect(schedule(streams, 1_250_000)).toEqual([{ stream: 0, delaySec: 0, offsetSec: 0.25 }])
    expect(schedule(streams, 2_000_000)).toEqual([])
  })
})

interface Fake {
  readonly deps: PlaybackDeps
  readonly started: Array<{ readonly when: number; readonly offset: number; readonly pan: number; readonly duration: number }>
  readonly fetched: string[]
  readonly calls: string[]
  readonly clock: { now: number; state: string }
}

/** A context whose clock the test moves, its suspends landing once `suspended` resolves, and a site serving `served` alone. */
const fake = (served: ReadonlySet<string>, suspended: Promise<void> = Promise.resolve()): Fake => {
  const started: Fake["started"] = []
  const fetched: string[] = []
  const calls: string[] = []
  const clock = { now: 10, state: "running" }
  const context: ContextLike = {
    get currentTime() {
      return clock.now
    },
    get state() {
      return clock.state
    },
    destination: {},
    createStereoPanner: () => ({ pan: { value: 0 }, connect: () => undefined, disconnect: () => undefined }),
    createBufferSource: () => {
      let pannedBy: { pan: { value: number } } | undefined
      const source = {
        buffer: null as { duration: number } | null,
        connect: (node: { pan: { value: number } }) => {
          pannedBy = node
        },
        start: (when: number, offset: number) => {
          started.push({ when, offset, pan: pannedBy?.pan.value ?? Number.NaN, duration: source.buffer?.duration ?? 0 })
        },
        stop: () => calls.push("stop"),
        disconnect: () => undefined
      }
      return source
    },
    decodeAudioData: async (bytes) => ({ duration: bytes.byteLength }),
    suspend: async () => {
      calls.push("suspend")
      await suspended
      clock.state = "suspended"
    },
    resume: async () => {
      calls.push("resume")
      clock.state = "running"
    },
    close: async () => {
      calls.push("close")
    }
  }
  return {
    deps: {
      context: () => context,
      bytes: async (href) => {
        fetched.push(href)
        return served.has(href) ? new ArrayBuffer(href.endsWith("/0") ? 3 : 2) : undefined
      }
    },
    started,
    fetched,
    calls,
    clock
  }
}

const PLAN = planOf(report()).plan as CallAudioPlan
const [ALICE, BOB] = PLAN.streams.map((one) => one.href) as [string, string]

describe("a call's playback", () => {
  it("fetches nothing and makes no context before the first play", () => {
    const site = fake(new Set([ALICE, BOB]))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    expect(site.fetched).toEqual([])
    expect(playback.contextState).toBeUndefined()
    expect(playback.positionUs()).toBeUndefined()
  })

  it("starts each file at its place from the call's first sample, through its side's pan, its position on the context's clock", async () => {
    const site = fake(new Set([ALICE, BOB]))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    await playback.play()
    expect(site.started).toEqual([
      { when: 10 + 0.011, offset: 0, pan: 1, duration: 3 },
      { when: 10, offset: 0, pan: -1, duration: 2 }
    ])
    expect(playback.state).toMatchObject({ kind: "playing", solo: undefined, fromUs: 40_000, toUs: 1_051_000 })
    site.clock.now = 10.5
    expect(playback.positionUs()).toBeCloseTo(540_000, 3)
  })

  it("pauses by suspending the context, resumes it, and moves both files on a seek", async () => {
    const site = fake(new Set([ALICE, BOB]))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    await playback.play()
    await playback.pause()
    expect(playback.state.kind).toBe("paused")
    expect(site.clock.state).toBe("suspended")
    await playback.resume()
    expect(site.calls).toEqual(["suspend", "resume"])
    site.started.length = 0
    site.clock.now = 11
    playback.seek(300_000)
    expect(site.calls.filter((call) => call === "stop").length).toBe(2)
    expect(site.started).toEqual([{ when: 11, offset: 0.249, pan: 1, duration: 3 }, { when: 11, offset: 0.26, pan: -1, duration: 2 }])
    expect(playback.positionUs()).toBeCloseTo(300_000, 3)
  })

  it("plays one stream alone over its own span, and stops at its end", async () => {
    const site = fake(new Set([ALICE, BOB]))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    await playback.play(1)
    expect(site.fetched).toEqual([BOB])
    expect(site.started.map((one) => one.pan)).toEqual([-1])
    expect(playback.state).toMatchObject({ kind: "playing", solo: 1, fromUs: 40_000, toUs: 540_000 })
    site.clock.now = 10.6
    expect(playback.tick()).toBeUndefined()
    expect(playback.state.kind).toBe("stopped")
  })

  it("marks a file the site does not serve missing, plays the call without it, and asks for it no more", async () => {
    const site = fake(new Set([BOB]))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    await playback.play()
    expect(playback.file(0)).toBe("missing")
    expect(playback.file(1)).toBe("ready")
    expect(site.started.map((one) => one.pan)).toEqual([-1])
    await playback.play()
    expect(site.fetched).toEqual([ALICE, BOB])
    const none = fake(new Set())
    const silent = new CallPlayback(PLAN, none.deps, () => undefined)
    await silent.play()
    expect(silent.state.kind).toBe("stopped")
    expect(none.started).toEqual([])
  })

  it("stops by suspending the context, and plays again by resuming it, after a pause as after a play", async () => {
    for (const paused of [false, true]) {
      const site = fake(new Set([ALICE, BOB]))
      const playback = new CallPlayback(PLAN, site.deps, () => undefined)
      await playback.play()
      if (paused) await playback.pause()
      playback.stop()
      await new Promise((resolve) => setTimeout(resolve, 0))
      expect(site.clock.state).toBe("suspended")
      await playback.play()
      expect(site.clock.state).toBe("running")
      expect(site.calls.filter((call) => call !== "stop")).toEqual(paused ? ["suspend", "suspend", "resume"] : ["suspend", "resume"])
      expect(playback.state.kind).toBe("playing")
    }
  })

  it("plays again at once after a stop whose suspend lands late, the context running", async () => {
    let land!: () => void
    const site = fake(new Set([ALICE, BOB]), new Promise<void>((resolve) => {
      land = resolve
    }))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    await playback.play()
    playback.stop()
    const again = playback.play()
    land()
    await again
    expect(site.clock.state).toBe("running")
    expect(site.calls.filter((call) => call !== "stop")).toEqual(["suspend", "resume"])
    expect(playback.state.kind).toBe("playing")
  })

  it("lets the context go when closed", async () => {
    const site = fake(new Set([ALICE, BOB]))
    const playback = new CallPlayback(PLAN, site.deps, () => undefined)
    await playback.play()
    playback.close()
    expect(site.calls).toContain("close")
    expect(playback.state.kind).toBe("stopped")
  })
})

const Pane = ({ media }: { readonly media: unknown }): JSX.Element => {
  const { layout, plan } = planOf(media)
  const player = useCallPlayer(layout as LadderLayout, plan)
  return (
    <LadderPane
      layout={layout}
      selectedId={undefined}
      onSelect={() => undefined}
      controls={player?.controls}
      overlay={player?.overlay}
    />
  )
}

describe("the ladder's pane with a player", () => {
  it("shows play call among its controls and a control on each kept stream's start row, nothing playing", () => {
    const markup = renderToStaticMarkup(<Pane media={report()} />)
    expect(markup).toContain("▶ play call")
    expect(markup).toContain('data-play="stopped"')
    expect(markup).toContain('data-audio="none"')
    expect(markup.match(/class="call-stream"/g)?.length).toBe(2)
    expect(markup).toContain("▶ R")
    expect(markup).toContain("▶ L")
    expect(markup).toContain('class="call-cursor" hidden=""')
  })

  it("is the pane it always was where the bundle keeps no audio", () => {
    const { layout } = planOf(report({}, false))
    const plain = renderToStaticMarkup(<LadderPane layout={layout} selectedId={undefined} onSelect={() => undefined} />)
    expect(renderToStaticMarkup(<Pane media={report({}, false)} />)).toBe(plain)
    expect(plain).not.toContain("call-")
    expect(plain).not.toContain("ladder-stage")
  })
})
