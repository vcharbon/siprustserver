/**
 * What a case file of a workspace imports by a name of the workspace's own: a
 * `paths` alias of its `tsconfig.json`, and a module that only its own copy of
 * an offered package has. It loads in a session and under `siprig-campaign
 * validate`, as an ES module and as CommonJS; a name that nothing answers is
 * refused with those offered, and with no file of the rig.
 */
import * as Effect from "effect/Effect"
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { CHECKOUT, SIPRIG, skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const CASES = `import { mediaMatrix } from "@sip/reference-pack/calls/shared/media/matrix.ts"\nexport default mediaMatrix({ reinvites: "relayed" })\n`

const FILES = {
  "tsconfig.json": `{ "compilerOptions": { "paths": { "@lib/*": ["./lib/*"] } } }`,
  "lib/tag.ts": `export const tag = "x"\n`,
  "alias.ts": `import { tag } from "@lib/tag.ts"\nif (tag !== "x") throw new Error("another tag")\n${CASES}`,
  "node_modules/effect/package.json": `{ "name": "effect", "version": "3.0.0", "exports": { "./Either": { "types": "./either.d.ts", "default": "./either.js" } } }`,
  "node_modules/effect/either.js": `exports.right = (one) => one\n`,
  "node_modules/effect/either.d.ts": `export declare const right: (one: number) => number\n`,
  "own.ts": `import { right } from "effect/Either"\nimport * as Effect from "effect/Effect"\nif (Effect.runSync(Effect.succeed(right(1))) !== 1) throw new Error("another")\n${CASES}`,
  "missing.ts": `import * as nothing from "effect/Nothing"\nif (nothing === undefined) throw new Error("none")\n${CASES}`,
  "unknown.ts": `import { nothing } from "@lab/nothing"\nif (nothing === undefined) throw new Error("none")\n${CASES}`
}

const laid = ({ workspace }: Place): void => {
  for (const [name, text] of Object.entries(FILES)) {
    fs.mkdirSync(path.dirname(path.join(workspace, name)), { recursive: true })
    fs.writeFileSync(path.join(workspace, name), text)
  }
}

/** The exit code of `siprig-campaign validate` of the workspace's `file`, run from there, and what it says. */
const validated = ({ workspace }: Place, file: string) => {
  const command = [path.join(SIPRIG, "src", "campaign-cli.ts"), "validate", "--sources", path.join(workspace, file)]
  const ran = spawnSync(path.join(SIPRIG, "node_modules", ".bin", "tsx"), command, { cwd: workspace, encoding: "utf8" })
  return { code: ran.status, said: `${ran.stdout}${ran.stderr}` }
}

const REFUSED = /Cannot find (?:effect\/Nothing|@lab\/nothing)\..* imports by name effect, @sip\/basic-case, @sip\/reference-pack\//

describe.skipIf(skipping)("a case file that imports by a name of its workspace's own", () => {
  for (const [kind, manifest] of [["an ES module", `{ "type": "module" }`], ["CommonJS", `{}`]] as const) {
    it(`passes a check read as ${kind}, and is refused with the names offered where nothing answers`, () =>
      onReference((place) =>
        Effect.sync(() => {
          laid(place)
          fs.writeFileSync(path.join(place.workspace, "package.json"), manifest)
          for (const file of ["alias.ts", "own.ts"]) expect(validated(place, file), file).toMatchObject({ code: 0, said: expect.stringContaining("0 problem(s)") })
          for (const file of ["missing.ts", "unknown.ts"]) {
            const { code, said } = validated(place, file)
            expect([code, said], file).toEqual([1, expect.stringMatching(REFUSED)])
            expect(said.replaceAll(place.workspace, ""), file).not.toContain(CHECKOUT)
          }
        })))
  }

  it("loads in a session, and is refused there with the names offered where nothing answers", () =>
    onReference((place) =>
      Effect.gen(function*() {
        laid(place)
        const { id } = yield* opened(place)
        for (const file of ["alias.ts", "own.ts"]) {
          expect(yield* valued(place, id, `const { length } = yield* load("${file}")`, "length > 0"), file).toBe(true)
        }
        expect(yield* asked(place, id, `import { right } from "effect/Either"\nprint(right(3))`)).toMatchObject({ _tag: "Done", printed: expect.stringContaining("3") })
        for (const file of ["missing.ts", "unknown.ts"]) {
          const answer = yield* asked(place, id, `yield* load("${file}")`)
          expect(answer, file).toMatchObject({ _tag: "Failed", error: { message: expect.stringMatching(/A session offers effect, @sip\/basic-case/) } })
          expect(JSON.stringify(answer), file).not.toContain(path.join(CHECKOUT, "ts", "session", "src"))
        }
      })))
})
