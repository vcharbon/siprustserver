/** What a call imports runs as the check read it: a package of the workspace's own, and JavaScript with its types beside it. */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import { inSession } from "./evaluator-harness.ts"

const writeAll = (root: string, files: Readonly<Record<string, string>>): void => {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true })
    fs.writeFileSync(path.join(root, name), text)
  }
}

it("imports a package installed in the workspace, in a call and in a file it loads", () =>
  inSession(({ run, workspace }) =>
    Effect.gen(function*() {
      writeAll(workspace, {
        "node_modules/tones/package.json": JSON.stringify({ name: "tones", type: "module", types: "./index.d.ts", exports: { ".": { types: "./index.d.ts", default: "./index.js" } } }),
        "node_modules/tones/index.d.ts": "export declare const busy: number\n",
        "node_modules/tones/index.js": "export const busy = 425\n",
        "helper.ts": "import { busy } from \"tones\"\nexport const half = busy / 2\n"
      })
      expect(yield* run("import { busy } from \"tones\"\nimport { half } from \"./helper.ts\"\n;[busy, half]")).toMatchObject({ _tag: "Done", value: "[ 425, 212.5 ]" })
    })
  ))

it("runs a JavaScript file by the types declared beside it, and reads it again once it or what it imports changed", () =>
  inSession(({ run, workspace }) =>
    Effect.gen(function*() {
      writeAll(workspace, {
        "tone.d.ts": "export declare const tone: () => number\nexport declare const fails: () => never\n",
        "tone.js": "import { base } from \"./base.js\"\nexport const tone = () => base + 1\nexport const fails = () => { throw new Error(\"no tone\") }\n",
        "base.js": "export const base = 400\n",
        "helper.ts": "import { tone } from \"./tone.js\"\nexport const twice = tone() * 2\n"
      })
      const load = "import { fails, tone } from \"./tone.js\"\nimport { twice } from \"./helper.ts\"\n;[tone(), twice]"
      expect(yield* run(load)).toMatchObject({ _tag: "Done", value: "[ 401, 802 ]" })
      writeAll(workspace, { "base.js": "export const base = 500\n" })
      expect(yield* run(load)).toMatchObject({ _tag: "Done", value: "[ 501, 1002 ]" })
      expect(yield* run("fails()")).toMatchObject({ _tag: "Failed", error: { message: expect.stringContaining("(tone.js:3:") } })
    })
  ))
