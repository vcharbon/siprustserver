/**
 * A call's playback on Web Audio: each stream's file fetched and decoded on
 * the first play that needs it, then started at its place on the run's
 * clock through a stereo panner of its side; the whole call or one stream
 * alone, paused and stopped (the context suspended, a play or a resume
 * waiting for that suspend before it resumes the context), resumed, sought.
 * The position is read off the context's clock. A file that does not fetch or
 * decode marks its stream missing and plays without it; nothing is thrown.
 * The context is made on the first play, so nothing sounds before a click.
 */
import { type CallAudioPlan, type CallStream, PAN, schedule } from "./call-audio.ts"

/** The parts of a decoded file the playback reads. */
export interface BufferLike {
  readonly duration: number
}

/** A started file. */
export interface SourceLike {
  buffer: BufferLike | null
  connect: (node: PannerLike) => unknown
  start: (when: number, offset: number) => void
  stop: () => void
  disconnect: () => void
}

export interface PannerLike {
  readonly pan: { value: number }
  connect: (node: unknown) => unknown
  disconnect: () => void
}

/** The parts of an `AudioContext` the playback uses. */
export interface ContextLike {
  readonly currentTime: number
  readonly state: string
  readonly destination: unknown
  createBufferSource: () => SourceLike
  createStereoPanner: () => PannerLike
  decodeAudioData: (bytes: ArrayBuffer) => Promise<BufferLike>
  suspend: () => Promise<void>
  resume: () => Promise<void>
  close: () => Promise<void>
}

/** How the playback reaches the browser: a context made on demand, a file's bytes or undefined where it is not served. */
export interface PlaybackDeps {
  readonly context: () => ContextLike
  readonly bytes: (href: string) => Promise<ArrayBuffer | undefined>
}

/** What one stream's file is: not asked yet, being fetched, decoded, or not to be had. */
export type FileState = "idle" | "loading" | "ready" | "missing"

/** What is playing: nothing, or the call (`solo` undefined) or one stream, playing or paused, over its span. */
export type PlayState =
  | { readonly kind: "stopped" }
  | {
    readonly kind: "loading" | "playing" | "paused"
    readonly solo: number | undefined
    readonly fromUs: number
    readonly toUs: number
  }

interface Started {
  readonly source: SourceLike
  readonly panner: PannerLike
}

export class CallPlayback {
  private readonly plan: CallAudioPlan
  private readonly deps: PlaybackDeps
  private readonly onChange: () => void
  private context: ContextLike | undefined
  private readonly buffers = new Map<number, BufferLike>()
  private readonly files = new Map<number, FileState>()
  private started: Started[] = []
  private current: PlayState = { kind: "stopped" }
  private anchorUs = 0
  private anchorSec = 0
  private generation = 0
  private suspending: Promise<void> = Promise.resolve()

  constructor(plan: CallAudioPlan, deps: PlaybackDeps, onChange: () => void) {
    this.plan = plan
    this.deps = deps
    this.onChange = onChange
  }

  /** What is playing. */
  get state(): PlayState {
    return this.current
  }

  /** The audio context's own state (`running`, `suspended`, `closed`); undefined before the first play. */
  get contextState(): string | undefined {
    return this.context?.state
  }

  /** What stream `stream`'s file is. */
  file(stream: number): FileState {
    return this.files.get(stream) ?? "idle"
  }

  /** The instant playing on the run's clock, within the span played; undefined while stopped or loading. */
  positionUs(): number | undefined {
    const play = this.current
    if (play.kind !== "playing" && play.kind !== "paused") return undefined
    const context = this.context
    const elapsed = context === undefined ? 0 : (context.currentTime - this.anchorSec) * 1_000_000
    return Math.min(Math.max(this.anchorUs + elapsed, play.fromUs), play.toUs)
  }

  /**
   * Plays the call, or stream `solo` alone, from the start of its span or
   * from `atUs` within it: its files fetched first where not yet, a stream
   * whose file is missing left out. Nothing plays where none is to be had.
   */
  async play(solo?: number, atUs?: number): Promise<void> {
    this.halt()
    const generation = ++this.generation
    const wanted = this.plan.streams.filter((one) => solo === undefined || one.stream === solo)
    if (wanted.length === 0) return this.onChange()
    const span = { fromUs: Math.min(...wanted.map((one) => one.fromUs)), toUs: Math.max(...wanted.map((one) => one.toUs)) }
    this.current = { kind: "loading", solo, ...span }
    const context = this.ensureContext()
    this.onChange()
    await Promise.all(wanted.map((one) => this.load(context, one)))
    if (generation !== this.generation) return
    const playable = wanted.filter((one) => this.buffers.has(one.stream))
    if (playable.length === 0) {
      this.current = { kind: "stopped" }
      this.onChange()
      return
    }
    await this.suspending
    if (generation !== this.generation) return
    if (context.state === "suspended") await context.resume().catch(() => undefined)
    if (generation !== this.generation) return
    this.current = { kind: "playing", solo, ...span }
    this.startAt(context, playable, Math.min(Math.max(atUs ?? span.fromUs, span.fromUs), span.toUs))
    this.onChange()
  }

  /** Suspends what plays, its position held. */
  async pause(): Promise<void> {
    const play = this.current
    if (play.kind !== "playing" || this.context === undefined) return
    this.current = { ...play, kind: "paused" }
    await this.suspend(this.context)
    this.onChange()
  }

  /** Resumes what was paused from where it was. */
  async resume(): Promise<void> {
    const play = this.current
    const context = this.context
    if (play.kind !== "paused" || context === undefined) return
    this.current = { ...play, kind: "playing" }
    await this.suspending
    await context.resume().catch(() => undefined)
    this.onChange()
  }

  /** Moves what plays or is paused to `atUs` on the run's clock, within its span; nothing while stopped. */
  seek(atUs: number): void {
    const play = this.current
    const context = this.context
    if ((play.kind !== "playing" && play.kind !== "paused") || context === undefined) return
    this.stopSources()
    const playable = this.plan.streams.filter((one) =>
      (play.solo === undefined || one.stream === play.solo) && this.buffers.has(one.stream)
    )
    this.startAt(context, playable, Math.min(Math.max(atUs, play.fromUs), play.toUs))
    this.onChange()
  }

  /** Stops what plays and suspends the context, which the next play resumes; the files stay decoded. */
  stop(): void {
    this.halt()
    if (this.context !== undefined) void this.suspend(this.context)
    this.onChange()
  }

  /** Stops what plays where its span is over; the position otherwise. */
  tick(): number | undefined {
    const at = this.positionUs()
    if (at !== undefined && this.current.kind === "playing" && at >= this.current.toUs) {
      this.stop()
      return undefined
    }
    return at
  }

  /** Stops and lets the context go. */
  close(): void {
    this.halt()
    const context = this.context
    this.context = undefined
    if (context !== undefined) void context.close().catch(() => undefined)
  }

  private halt(): void {
    this.generation++
    this.stopSources()
    this.current = { kind: "stopped" }
  }

  private suspend(context: ContextLike): Promise<void> {
    this.suspending = context.suspend().catch(() => undefined)
    return this.suspending
  }

  private ensureContext(): ContextLike {
    this.context ??= this.deps.context()
    return this.context
  }

  private async load(context: ContextLike, one: CallStream): Promise<void> {
    const state = this.file(one.stream)
    if (state === "ready" || state === "missing") return
    this.files.set(one.stream, "loading")
    const bytes = await this.deps.bytes(one.href).catch(() => undefined)
    const buffer = bytes === undefined ? undefined : await context.decodeAudioData(bytes).catch(() => undefined)
    if (buffer === undefined) this.files.set(one.stream, "missing")
    else {
      this.buffers.set(one.stream, buffer)
      this.files.set(one.stream, "ready")
    }
    this.onChange()
  }

  private startAt(context: ContextLike, streams: readonly CallStream[], atUs: number): void {
    this.anchorUs = atUs
    this.anchorSec = context.currentTime
    for (const one of schedule(streams, atUs)) {
      const stream = streams.find((candidate) => candidate.stream === one.stream)
      const buffer = this.buffers.get(one.stream)
      if (stream === undefined || buffer === undefined) continue
      const source = context.createBufferSource()
      source.buffer = buffer
      const panner = context.createStereoPanner()
      panner.pan.value = PAN[stream.side]
      source.connect(panner)
      panner.connect(context.destination)
      source.start(context.currentTime + one.delaySec, one.offsetSec)
      this.started.push({ source, panner })
    }
  }

  private stopSources(): void {
    for (const { source, panner } of this.started) {
      source.stop()
      source.disconnect()
      panner.disconnect()
    }
    this.started = []
  }
}

/** The browser's own: a fresh `AudioContext`, and a file's bytes where it answers 200. */
export const browserDeps: PlaybackDeps = {
  context: () => new AudioContext() as unknown as ContextLike,
  bytes: async (href) => {
    const response = await fetch(href)
    return response.ok ? await response.arrayBuffer() : undefined
  }
}
