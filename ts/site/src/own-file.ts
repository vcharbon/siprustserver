/**
 * A file of a directory read as the directory's own, through one handle: the
 * file opened once without following a link at its name and without waiting
 * on a writer, then held only where that handle is a regular file of one name
 * whose device and inode are the ones its path, its own real path, names. A
 * link anywhere on the way, a second name standing elsewhere, or a file
 * swapped at its name between the open and the checks is refused. Every byte
 * read comes from the handle checked, never from the path again.
 */
import * as Effect from "effect/Effect"
import { constants } from "node:fs"
import { type FileHandle, lstat, open, realpath } from "node:fs/promises"
import { Readable } from "node:stream"

/** An open file held as its directory's own, with what its handle stated. */
export interface OwnFile {
  readonly handle: FileHandle
  readonly size: number
  readonly mtimeMs: number
}

const FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK

const closeHandle = (handle: FileHandle): Effect.Effect<void> => Effect.promise(() => handle.close().catch(() => undefined))

/** Closes `file`'s handle; a close that fails is a handle already gone. */
export const close = (file: OwnFile): Effect.Effect<void> => closeHandle(file.handle)

const ownStats = (handle: FileHandle, at: string) =>
  Effect.tryPromise(async () => {
    const held = await handle.stat({ bigint: true })
    if (!held.isFile() || held.nlink !== 1n) return undefined
    if ((await realpath(at)) !== at) return undefined
    const named = await lstat(at, { bigint: true })
    return named.dev === held.dev && named.ino === held.ino ? held : undefined
  }).pipe(Effect.orElseSucceed(() => undefined))

/** The file at the absolute path `at`, opened as its directory's own; undefined, with nothing left open, where it is not one. */
export const openOwn = (at: string): Effect.Effect<OwnFile | undefined> =>
  Effect.uninterruptible(
    Effect.gen(function*() {
      const handle = yield* Effect.tryPromise(() => open(at, FLAGS)).pipe(Effect.orElseSucceed(() => undefined))
      if (handle === undefined) return undefined
      const held = yield* ownStats(handle, at)
      if (held === undefined) {
        yield* closeHandle(handle)
        return undefined
      }
      return { handle, size: Number(held.size), mtimeMs: Number(held.mtimeMs) }
    })
  )

/** `file`'s text, read from its handle; undefined where its handle stated more than `maxBytes` or a read fails. */
export const readText = (file: OwnFile, maxBytes: number): Effect.Effect<string | undefined> =>
  file.size > maxBytes
    ? Effect.succeed(undefined)
    : Effect.tryPromise(async () => {
      const bytes = Buffer.alloc(file.size)
      let filled = 0
      while (filled < bytes.length) {
        const { bytesRead } = await file.handle.read(bytes, filled, bytes.length - filled, filled)
        if (bytesRead === 0) break
        filled += bytesRead
      }
      return bytes.subarray(0, filled).toString("utf8")
    }).pipe(Effect.orElseSucceed(() => undefined))

/** `file`'s bytes as its handle stated their length, streamed from that handle, which the stream closes when it ends or is destroyed. */
export const bodyOf = (file: OwnFile): Readable => {
  if (file.size > 0) return file.handle.createReadStream({ start: 0, end: file.size - 1, autoClose: true })
  void file.handle.close().catch(() => undefined)
  return Readable.from([])
}
