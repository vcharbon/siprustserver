/**
 * A file read as its directory's own, when what its path names changes
 * between the open and the checks: the handle held is refused unless it is
 * the file the path, through no link, names once the open is done. The path's
 * resolution is held back by a stand-in of `realpath` until the test has made
 * its change, so that each interleaving runs in a fixed order.
 */
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { Effect } from "effect"
import { afterAll, afterEach, describe, expect, it, vi } from "vitest"
import * as OwnFile from "../src/own-file.ts"

const between = vi.hoisted(() => ({ change: undefined as (() => void) | undefined }))

vi.mock("node:fs/promises", async (original) => {
  const actual = await original<typeof import("node:fs/promises")>()
  return {
    ...actual,
    realpath: async (at: string) => {
      between.change?.()
      between.change = undefined
      return actual.realpath(at)
    }
  }
})

const dirs: Array<string> = []
afterAll(() => {
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true })
})
afterEach(() => {
  between.change = undefined
})

/** A directory `own` holding `media/stream-0.wav`, and beside it `elsewhere/stream-0.wav` holding other bytes. */
const layout = () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "site-own-file-"))
  dirs.push(root)
  const own = path.join(root, "own")
  fs.mkdirSync(path.join(own, "media"), { recursive: true })
  fs.writeFileSync(path.join(own, "media", "stream-0.wav"), "the kept file")
  fs.mkdirSync(path.join(root, "elsewhere"))
  fs.writeFileSync(path.join(root, "elsewhere", "stream-0.wav"), "another file")
  return { root, own, at: path.join(own, "media", "stream-0.wav") }
}

const read = (at: string) =>
  Effect.runPromise(
    Effect.gen(function*() {
      const file = yield* OwnFile.openOwn(at)
      if (file === undefined) return undefined
      return yield* OwnFile.readText(file, 1024).pipe(Effect.ensuring(OwnFile.close(file)))
    })
  )

describe("a file read as its directory's own", () => {
  it("is read from the handle opened where nothing changes", async () => {
    expect(await read(layout().at)).toBe("the kept file")
  })

  it("is refused where its directory was a link at the open and is its own once the open is done", async () => {
    const { root, own, at } = layout()
    const media = path.join(own, "media")
    fs.renameSync(media, path.join(root, "own-media"))
    fs.symlinkSync(path.join(root, "elsewhere"), media)
    between.change = () => {
      fs.rmSync(media)
      fs.renameSync(path.join(root, "own-media"), media)
    }
    expect(await read(at)).toBeUndefined()
  })

  it("is never opened through a link at its name, even where the link's target takes the name once the open is done", async () => {
    const { root, at } = layout()
    const target = path.join(root, "elsewhere", "stream-0.wav")
    fs.rmSync(at)
    fs.symlinkSync(target, at)
    between.change = () => fs.renameSync(target, at)
    expect(await read(at)).toBeUndefined()
  })

  it("is refused where another file takes its name once the open is done", async () => {
    const { root, at } = layout()
    between.change = () => fs.renameSync(path.join(root, "elsewhere", "stream-0.wav"), at)
    expect(await read(at)).toBeUndefined()
  })
})
