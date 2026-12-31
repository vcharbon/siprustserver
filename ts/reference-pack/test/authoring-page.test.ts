/**
 * The page a case is written from (`basic-case/README.md`): each whole case it shows is a source
 * of `calls/`, word for word, which the campaign of `calls-campaign.test.ts` runs.
 */
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const read = (...at: ReadonlyArray<string>): string => fs.readFileSync(path.join(PACK, ...at), "utf8")

it("shows the sources the checks run", () => {
  const shown = [...read("..", "basic-case", "README.md").matchAll(/```ts\n([\s\S]*?)```/g)].map((block) => block[1])
  expect(shown).toEqual([read("calls", "near-raw.ts"), read("calls", "raw-invite.ts"), read("calls", "ring-in-time.ts")])
})
