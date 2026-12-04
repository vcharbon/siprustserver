/**
 * A run's replayed media with no capture beside it (an authored case): the
 * replay whose cell is the run's own bundle, its streams, legs, hops and
 * media lines alone. A run the store holds no replay of shows nothing.
 */
import type { JSX } from "react"
import { useMemo } from "react"
import { api, type CaseReplay, useAsync } from "../api.ts"
import { readReplay, replayOfBundle } from "../replay-media.ts"
import { ReplayMedia } from "./ReplayMedia.tsx"

/** The replay of `replays` whose cell is `bundle`, alone; nothing where none is. */
export const ReplayOfBundle = (
  { replays, bundle }: { readonly replays: readonly CaseReplay[]; readonly bundle: string }
): JSX.Element | null => {
  const own = replayOfBundle(replays, bundle)
  const read = useMemo(() => (own === undefined ? undefined : readReplay(own)), [own])
  if (own === undefined || read === undefined) return null
  return (
    <section className="call-media replays-of-case">
      <h3>replayed media</h3>
      <ReplayMedia read={read} replay={own} />
    </section>
  )
}

export const ReplaysOfCase = (
  { caseKey, bundle }: { readonly caseKey: string; readonly bundle: string }
): JSX.Element | null => {
  const found = useAsync(() => api.caseReplays(caseKey), `${caseKey}#replays`)
  if (found.state === "loading") return null
  if (found.state === "error") return <p className="error">replays: {found.message}</p>
  return <ReplayOfBundle replays={found.value.replays} bundle={bundle} />
}
