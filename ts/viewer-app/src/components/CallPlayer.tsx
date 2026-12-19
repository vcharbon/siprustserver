/**
 * A call's player on its ladder: "play call" with pause, resume and stop
 * among the ladder's controls; on each stream's start row that has a file, a
 * control playing that stream alone; a cursor across the ladder at the
 * instant playing, moved on animation frames from the audio clock, the
 * ladder's box scrolled after it while it plays. A row
 * clicked while something plays or is paused moves the playback there. A
 * stream whose file does not fetch says `no file` and is disabled. The player
 * exposes what plays (`data-play`), the audio context's state
 * (`data-audio`) and the cursor's height (`data-y`).
 */
import { eventAtUs, type LadderEvent, type LadderLayout, yAtUs } from "@sip/viewer-core"
import type { ReactNode } from "react"
import { useEffect, useMemo, useRef, useState } from "react"
import type { CallAudioPlan, CallStream, Side } from "../call-audio.ts"
import { browserDeps, CallPlayback, type PlaybackDeps } from "../call-playback.ts"

/** A call's player: its controls, its layer over the ladder, and the seek a row's click asks for. */
export interface CallPlayer {
  readonly controls: ReactNode
  readonly overlay: ReactNode
  readonly seek: (event: LadderEvent) => void
}

const SIDE_LETTER: Readonly<Record<Side, string>> = { left: "L", right: "R", centre: "C" }

const seconds = (us: number): string => (us / 1_000_000).toFixed(1)

/** The ladder's box scrolled to bring height `y` a third of the way down it, where `y` has left its view. */
const keepInView = (box: HTMLElement | null, y: number): void => {
  if (box === null || (y >= box.scrollTop && y <= box.scrollTop + box.clientHeight - 24)) return
  box.scrollTop = Math.max(y - box.clientHeight / 3, 0)
}

const streamTitle = (one: CallStream): string =>
  `stream ${one.stream} alone · heard by ${one.toLeg === undefined ? "none" : `leg ${one.toLeg}`} · ${one.side}`

/** The player of `plan` on `layout`'s ladder; none where either is absent. */
export const useCallPlayer = (
  layout: LadderLayout | undefined,
  plan: CallAudioPlan | undefined,
  deps: PlaybackDeps = browserDeps
): CallPlayer | undefined => {
  const [, setChanges] = useState(0)
  const playback = useMemo(
    () => (plan === undefined ? undefined : new CallPlayback(plan, deps, () => setChanges((n) => n + 1))),
    [plan, deps]
  )
  useEffect(() => () => playback?.close(), [playback])
  const cursor = useRef<HTMLDivElement | null>(null)
  const clock = useRef<HTMLSpanElement | null>(null)
  const state = playback?.state ?? { kind: "stopped" as const }
  const moving = state.kind === "playing" || state.kind === "paused"
  useEffect(() => {
    if (playback === undefined || layout === undefined || !moving) return
    let frame = 0
    const step = () => {
      const at = playback.tick()
      const y = at === undefined ? undefined : yAtUs(layout, at)
      const line = cursor.current
      if (line !== null && y !== undefined) {
        line.style.transform = `translateY(${y}px)`
        line.dataset["y"] = y.toFixed(1)
        if (playback.state.kind === "playing") keepInView(line.closest<HTMLElement>(".ladder-scroll"), y)
      }
      const shown = playback.state
      if (clock.current !== null && at !== undefined && shown.kind !== "stopped") {
        clock.current.textContent = `${seconds(at - shown.fromUs)} / ${seconds(shown.toUs - shown.fromUs)} s`
      }
      if (at !== undefined) frame = requestAnimationFrame(step)
    }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [playback, layout, moving])
  if (layout === undefined || plan === undefined || playback === undefined) return undefined
  const solo = state.kind === "stopped" ? undefined : state.solo
  const missing = plan.streams.filter((one) => playback.file(one.stream) === "missing").length
  const controls = (
    <div className="call-player" data-play={state.kind} data-audio={playback.contextState ?? "none"}>
      {(state.kind === "stopped" || state.kind === "loading") && (
        <button
          type="button"
          disabled={state.kind === "loading" || missing === plan.streams.length}
          title="every stream at its place in the call"
          onClick={() => void playback.play()}
        >
          ▶ play call
        </button>
      )}
      {state.kind === "playing" && <button type="button" onClick={() => void playback.pause()}>⏸ pause</button>}
      {state.kind === "paused" && <button type="button" onClick={() => void playback.resume()}>▶ resume</button>}
      {state.kind !== "stopped" && <button type="button" onClick={() => playback.stop()}>■ stop</button>}
      {state.kind === "loading" && <span className="muted">loading…</span>}
      {moving && (
        <span className="muted mono">
          {solo === undefined ? "call" : `stream ${solo}`} · <span ref={clock} className="call-clock" />
        </span>
      )}
      {missing > 0 && <span className="muted">{missing} no file</span>}
      <span className="muted" title="what the caller hears left, the callee right, any other party centre">
        L caller · R callee
      </span>
    </div>
  )
  const overlay = (
    <div className="call-overlay" style={{ width: layout.width, height: layout.height }}>
      {plan.streams.map((one) => {
        const file = playback.file(one.stream)
        return (
          <button
            key={one.stream}
            type="button"
            className={`call-stream${solo === one.stream ? " on" : ""}`}
            style={{ left: one.x, top: one.y - 11 }}
            disabled={file === "missing" || file === "loading"}
            title={file === "missing" ? `stream ${one.stream}: no file` : streamTitle(one)}
            data-stream={one.stream}
            onClick={() => void playback.play(one.stream)}
          >
            {file === "missing" ? "no file" : `▶ ${SIDE_LETTER[one.side]}`}
          </button>
        )
      })}
      <div ref={cursor} className="call-cursor" hidden={!moving} style={{ width: layout.width }} />
    </div>
  )
  const seek = (event: LadderEvent): void => {
    const at = eventAtUs(event)
    if (at !== undefined) playback.seek(at)
  }
  return { controls, overlay, seek }
}
