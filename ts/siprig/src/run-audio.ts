/** Why a run asked for audio holds none, so that a call nobody talked in is not read as one nobody heard. */
import type { Cell } from "@sip/campaign-runner/cell"
import type { Level } from "@sip/campaign-runner/kept-audio"

/** What a run of `cells` on `lane` notes where `audio` is asked for and no party talks; undefined where one does, or none is asked for. */
export const silentOf = (
  audio: Level | undefined,
  lane: { readonly id: string; readonly chain: { readonly media: boolean } },
  cells: ReadonlyArray<Pick<Cell, "planes">>
): string | undefined => {
  if (audio === undefined || audio === "none") return undefined
  if (!lane.chain.media) return `nobody talked: no media crosses the system of ${lane.id}, as its lane file states (\`media = false\`)`
  if (cells.some(({ planes }) => planes.includes("media"))) return undefined
  return "nobody talked: no case asks for it. `planes: [\"signalling\", \"media\"]` in `defineBasicCase` makes both parties talk while the call is up: `examples(\"audio\")`"
}

export * as RunAudio from "./run-audio.ts"
