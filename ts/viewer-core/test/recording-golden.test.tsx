import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { Ladder } from "../src/components/Ladder.tsx"
import { buildRecordingLayout } from "../src/recording/layout.ts"
import { parseRecording } from "../src/recording/parse.ts"
import { runDocument, runRecording } from "./run-media-fixture.ts"

const layout = () => buildRecordingLayout(parseRecording(runRecording()), { document: runDocument(), title: "run" })

describe("a run's ladder with no media", () => {
  it("lays out and draws as the golden files state", async () => {
    await expect(`${JSON.stringify(layout(), null, 2)}\n`).toMatchFileSnapshot("./golden/recording-layout.json")
    await expect(`${renderToStaticMarkup(<Ladder layout={layout()} />)}\n`).toMatchFileSnapshot("./golden/recording-ladder.svg")
  })
})
