/** The workspace's own `.gitignore`: lines added to it, whatever it already holds kept. */
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"

/** What a line names, whether it leaves it out or takes it back (`!`), anchored at the workspace or not, as a directory or not. */
const namedBy = (line: string): string => line.trim().replace(/^!/, "").replace(/^\//, "").replace(/\/$/, "")

/**
 * The lines of `lines` that name what no line of `held` names. One that takes
 * it back (`!/pcaps/`) or names a part of it (`/pcaps/*`, `!/pcaps/golden/`)
 * names it: its owner decided it, and git reads no exception inside a
 * directory left out whole.
 */
const missingFrom = (held: string, lines: ReadonlyArray<string>): ReadonlyArray<string> => {
  const stated = held.split("\n").map(namedBy)
  return lines.filter((line) => {
    const name = namedBy(line)
    return !stated.some((one) => one === name || one.startsWith(`${name}/`))
  })
}

/** Adds to the end of the `.gitignore` of the workspace at `root` each of `lines` it lacks; the file where it was written, none where it held them all. */
export const add = Effect.fn("GitIgnore.add")(function*(root: string, lines: ReadonlyArray<string>) {
  const fs = yield* FileSystem.FileSystem
  const file = path.join(root, ".gitignore")
  const held = (yield* fs.exists(file)) ? yield* fs.readFileString(file) : ""
  const missing = missingFrom(held, lines)
  if (missing.length === 0) return undefined
  yield* fs.writeFileString(file, `${held}${held === "" || held.endsWith("\n") ? "" : "\n"}${missing.join("\n")}\n`)
  return file
})
