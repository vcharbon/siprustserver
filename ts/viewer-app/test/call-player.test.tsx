/**
 * The player's hook over its lifetime: the cursor's animation frame cancelled
 * and the audio context closed when the ladder leaves the page, and when
 * another cell's ladder takes its place. The hook runs under a stand-in of
 * React's state, memo, ref and effect hooks that renders once per call and
 * runs an effect, after its last run's cleanup, where its dependencies
 * changed, so that its effects run without a DOM.
 */
import type { ReactElement, ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { useCallPlayer } from "../src/components/CallPlayer.tsx"
import { fake, planOf, report } from "./call-audio-fixture.ts"

const react = vi.hoisted(() => {
  interface Slot {
    value?: unknown
    deps?: ReadonlyArray<unknown>
    effect?: () => unknown
    cleanup?: unknown
    pending?: boolean
  }
  const slots: Slot[] = []
  let at = 0
  const slot = (): Slot => (slots[at++] ??= {})
  const changed = (last: ReadonlyArray<unknown> | undefined, next: ReadonlyArray<unknown>) =>
    last === undefined || last.length !== next.length || last.some((one, index) => !Object.is(one, next[index]))
  const cleanUp = (one: Slot) => {
    if (typeof one.cleanup === "function") one.cleanup()
    one.cleanup = undefined
  }
  return {
    useState: (initial: unknown) => {
      const one = slot()
      if (!("value" in one)) one.value = initial
      return [one.value, (next: unknown) => {
        one.value = typeof next === "function" ? (next as (last: unknown) => unknown)(one.value) : next
      }]
    },
    useMemo: (make: () => unknown, deps: ReadonlyArray<unknown>) => {
      const one = slot()
      if (changed(one.deps, deps)) {
        one.value = make()
        one.deps = deps
      }
      return one.value
    },
    useRef: (initial: unknown) => {
      const one = slot()
      if (!("value" in one)) one.value = { current: initial }
      return one.value
    },
    useEffect: (effect: () => unknown, deps: ReadonlyArray<unknown>) => {
      const one = slot()
      if (!changed(one.deps, deps)) return
      one.effect = effect
      one.deps = deps
      one.pending = true
    },
    render: <A,>(hook: () => A): A => {
      at = 0
      const out = hook()
      for (const one of slots) {
        if (one.pending !== true) continue
        one.pending = false
        cleanUp(one)
        one.cleanup = one.effect?.()
      }
      return out
    },
    unmount: () => {
      for (const one of slots) cleanUp(one)
      slots.length = 0
    }
  }
})

vi.mock("react", async (original) => ({
  ...(await original<typeof import("react")>()),
  useState: react.useState,
  useMemo: react.useMemo,
  useRef: react.useRef,
  useEffect: react.useEffect
}))

/** The handler of the button of `node`'s tree whose text is `label`. */
const clickOf = (node: ReactNode, label: string): (() => void) | undefined => {
  if (node === null || typeof node !== "object" || !("props" in node)) return undefined
  const props = (node as ReactElement<{ readonly children?: ReactNode; readonly onClick?: () => void }>).props
  const text = [props.children].flat().filter((one) => typeof one === "string").join("")
  if (props.onClick !== undefined && text.includes(label)) return props.onClick
  for (const child of [props.children].flat()) {
    const found = clickOf(child as ReactNode, label)
    if (found !== undefined) return found
  }
  return undefined
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0))

describe("a call's player over its ladder's lifetime", () => {
  const frames = { asked: [] as number[], cancelled: [] as number[] }
  beforeEach(() => {
    frames.asked.length = 0
    frames.cancelled.length = 0
    vi.stubGlobal("requestAnimationFrame", () => frames.asked.push(frames.asked.length + 1))
    vi.stubGlobal("cancelAnimationFrame", (frame: number) => frames.cancelled.push(frame))
  })
  afterEach(() => {
    react.unmount()
    vi.unstubAllGlobals()
  })

  const playing = async (site: ReturnType<typeof fake>, media = report()) => {
    const { layout, plan } = planOf(media)
    const first = react.render(() => useCallPlayer(layout, plan, site.deps))
    clickOf(first?.controls, "play call")?.()
    await settle()
    react.render(() => useCallPlayer(layout, plan, site.deps))
    return { layout, plan }
  }

  it("asks for an animation frame while it plays, cancels it and closes its context when the ladder leaves", async () => {
    const site = fake(new Set(planOf(report()).plan?.streams.map((one) => one.href)))
    await playing(site)
    expect(site.clock.state).toBe("running")
    expect(frames.asked).toEqual([1])
    react.unmount()
    expect(frames.cancelled).toEqual([1])
    expect(site.calls).toContain("close")
  })

  it("cancels the frame and closes the context of the cell playing when another cell's ladder takes its place", async () => {
    const site = fake(new Set(planOf(report()).plan?.streams.map((one) => one.href)))
    const { layout } = await playing(site)
    const other = fake(new Set())
    react.render(() => useCallPlayer(layout, planOf(report()).plan, other.deps))
    expect(frames.cancelled).toEqual([1])
    expect(site.calls).toContain("close")
  })
})
