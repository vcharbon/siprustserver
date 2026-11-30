/**
 * A case's replayed media with no capture beside it (an authored case): its
 * replays the store holds to pick from, the one on the page's lane first, and
 * the replay's streams, legs, hops and media lines alone.
 */
import type { JSX } from "react"
import { useMemo, useState } from "react"
import { api, useAsync } from "../api.ts"
import { pickedReplay, readReplay } from "../replay-media.ts"
import { ReplayMedia, ReplayPicker } from "./ReplayMedia.tsx"

export const ReplaysOfCase = (
  { caseKey, lane }: { readonly caseKey: string; readonly lane: string | undefined }
): JSX.Element | null => {
  const [key, setKey] = useState<string | undefined>(undefined)
  const found = useAsync(() => api.caseReplays(caseKey), `${caseKey}#replays`)
  const replays = found.state === "ok" ? found.value.replays : undefined
  const picked = replays === undefined ? undefined : pickedReplay(replays, key, lane)
  const read = useMemo(() => (picked === undefined ? undefined : readReplay(picked)), [picked])
  if (found.state === "loading") return <p className="muted">loading…</p>
  if (found.state === "error") return <p className="error">replays: {found.message}</p>
  return (
    <section className="call-media replays-of-case">
      <h3>replayed media <span className="count">{found.value.replays.length}</span></h3>
      {read === undefined
        ? <p className="muted">none</p>
        : (
          <>
            <ReplayPicker replays={found.value.replays} picked={picked} onPick={setKey} />
            <ReplayMedia read={read} />
          </>
        )}
    </section>
  )
}
