/**
 * A two-party call with its kept audio, and a fake Web Audio and site, for the
 * tests of the call's player: Alice dials out on leg A and Bob is dialled in
 * on leg B, each stream due some milliseconds after its leg's 200.
 */
import { callAudioPlan, cellAudioHref, sidesOf } from "../src/call-audio.ts"
import type { ContextLike, PlaybackDeps } from "../src/call-playback.ts"
import { cellLadder } from "../src/cell-ladder.ts"

const line = (seq: number, dir: "in" | "out", atUs: number, step: string, msg: Record<string, unknown>): string =>
  JSON.stringify({ seq, dir, at_us: atUs, step, msg })

/** Alice's leg A gets its 200 at 30 ms (s2); Bob's leg B sends it at 29 ms (s4). */
export const RECORDING = {
  A: [line(1, "out", 0, "s1", { method: "INVITE" }), line(2, "in", 30_000, "s2", { status: 200, reason: "OK", "cseq-method": "INVITE" })].join("\n"),
  B: [line(1, "in", 1_000, "s3", { method: "INVITE" }), line(2, "out", 29_000, "s4", { status: 200, reason: "OK", "cseq-method": "INVITE" })].join("\n")
}

/** Alice's stream due 20 ms after her 200, Bob's 10 ms after his. */
export const PIVOT = {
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

/** Alice's stream kept for 1 s, Bob's for 0.5 s; with `audio` false, the same report keeping no file. */
export const report = (overrides: Record<string, unknown> = {}, audio = true) => ({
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
export const LEGS = [{ id: "A", actor: "alice", dir: "out" as const }, { id: "B", actor: "bob", dir: "in" as const }]

/** The ladder of the call whose report is `media`, and its player's plan, each file served at `href`. */
export const planOf = (media: unknown, href = (stream: number) => cellAudioHref("cap.pcap", "run12", "cell 1", stream)) => {
  const ladder = cellLadder({ recording: RECORDING, pivot: PIVOT, media }, "cell-1")
  return { layout: ladder.layout, plan: callAudioPlan(ladder.layout, ladder.recording.messages, ladder.media, sidesOf(LEGS, []), href) }
}

/** What the fake Web Audio and site were asked. */
export interface Fake {
  readonly deps: PlaybackDeps
  readonly started: Array<{ readonly when: number; readonly offset: number; readonly pan: number; readonly duration: number }>
  readonly fetched: string[]
  readonly calls: string[]
  readonly clock: { now: number; state: string }
}

/**
 * A context whose clock the test moves, its suspends landing once `suspended`
 * resolves and its resumes once `resumed` does, and a site serving `served`
 * alone.
 */
export const fake = (
  served: ReadonlySet<string>,
  suspended: Promise<void> = Promise.resolve(),
  resumed: Promise<void> = Promise.resolve()
): Fake => {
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
      await resumed
      clock.state = "running"
    },
    close: async () => {
      calls.push("close")
      clock.state = "closed"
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
