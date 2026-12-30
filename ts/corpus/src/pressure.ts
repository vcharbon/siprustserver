/**
 * The CPU pressure of the box over a run: the share of its time some task of
 * the box was ready and waited for a core, off the kernel's own count
 * (`/proc/pressure/cpu`). A real-clock cell measures wall time, so a red one
 * of a run the box was short of CPU under may be the box's, not the system's.
 */
import * as Clock from "effect/Clock"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"

/** The kernel's pressure file; a test names another. */
export const File = Context.Reference<string>("@sip/corpus/Pressure/File", { defaultValue: () => "/proc/pressure/cpu" })

/** The share of a run's time from which a run says the box was short of CPU. */
export const HIGH = 0.25

/** The microseconds `text`, a pressure file, counts some task as waiting; `undefined` where it states none. */
export const stalledUsOf = (text: string): number | undefined => {
  const total = /^some .*\btotal=(\d+)/m.exec(text)?.[1]
  return total === undefined ? undefined : Number(total)
}

/** What a run of `spanMs` is told where some task waited `stalledUs` of it; `undefined` under {@link HIGH}. */
export const noteOf = (stalledUs: number, spanMs: number): string | undefined => {
  const share = spanMs <= 0 ? 0 : Math.min(1, stalledUs / 1000 / spanMs)
  return share < HIGH ? undefined : `the box was short of CPU: some task waited for a core ${Math.round(share * 100)} % of the time`
}

const stalled = Effect.gen(function*() {
  const file = yield* File
  const text = yield* Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readFileString(file)).pipe(Effect.orElseSucceed(() => ""))
  return stalledUsOf(text)
})

/** Starts the measure; answers how to read what the time since then came to, `undefined` where low or not known. */
export const measured = Effect.gen(function*() {
  const context = yield* Effect.context<FileSystem.FileSystem>()
  const from = yield* stalled
  const at = yield* Clock.currentTimeMillis
  return Effect.gen(function*() {
    const to = yield* stalled
    return from === undefined || to === undefined ? undefined : noteOf(to - from, (yield* Clock.currentTimeMillis) - at)
  }).pipe(Effect.provideContext(context))
})
