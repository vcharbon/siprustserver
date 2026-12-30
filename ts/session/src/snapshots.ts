/**
 * The files of a workspace as a session has read them. A snapshot is one
 * version of a file with the snapshots its imports lead to, kept once taken:
 * what was read through it stays the same when the file changes or goes. Two
 * readings of a file that has not changed, nor any file it reaches, are one
 * snapshot, so a class of it stays one type.
 */
import { createHash } from "node:crypto"
import * as path from "node:path"
import ts from "typescript"

export interface Snapshot {
  /** The file, absolute. */
  readonly file: string
  /** A hash of its text and of every workspace file it reaches. */
  readonly version: string
  readonly text: string
  /** The JavaScript file that runs in its place, where it only declares the types of one. */
  readonly runs?: string
  /** The workspace files its imports name, by specifier; those of the file that runs in its place too. */
  readonly imports: ReadonlyMap<string, Snapshot>
}

/** A file as it stands now: its texts, and the workspace files its imports name. */
interface Standing {
  readonly text: string
  readonly runs?: string
  /** What tells one version of it from another. */
  readonly hashed: string
  readonly imports: ReadonlyMap<string, string>
}

const hashOf = (parts: Iterable<string>): string => {
  const hash = createHash("sha256")
  for (const part of parts) hash.update(`${part}\0`)
  return hash.digest("hex").slice(0, 16)
}

/** `from` and everything it leads to by `next`, `from` first. */
const reached = <A>(from: A, next: (one: A) => Iterable<A>): ReadonlyArray<A> => {
  const seen = new Set([from])
  for (const one of seen) for (const other of next(one)) seen.add(other)
  return [...seen]
}

const specifiersOf = (file: string, text: string): ReadonlyArray<string> =>
  file.endsWith(".json") ? [] : ts.preProcessFile(text, true, false).importedFiles.map(({ fileName }) => fileName)

const DECLARATION = /\.d\.([cm]?)ts$/

/** The JavaScript file whose types `file` declares; undefined for one that is no declaration file. */
const declaredBy = (file: string): string | undefined => (DECLARATION.test(file) ? file.replace(DECLARATION, ".$1js") : undefined)

/** The declaration file that would state the types of the JavaScript `file`. */
const declarationOf = (file: string): string => file.replace(/\.([cm]?)js$/, ".d.$1ts")

/** The directory at the workspace's root a snapshot's module stands in for the checker. */
const VERSION_DIRECTORY = /\.v-[0-9a-f]{16}\//g

export class Snapshots {
  readonly #taken = new Map<string, Snapshot>()

  /** `find` answers the workspace file a specifier names in a file, undefined where it names none. */
  constructor(readonly workspace: string, readonly find: (specifier: string, containing: string) => string | undefined) {}

  /** The name the checker reads `snapshot` by. */
  nameOf({ file, version }: Pick<Snapshot, "file" | "version">): string {
    return path.join(this.workspace, `.v-${version}`, path.relative(this.workspace, file))
  }

  /** The snapshot the checker reads by `name`. */
  named(name: string): Snapshot | undefined {
    return this.#taken.get(name)
  }

  /** The snapshot of `file` at `version`, or of the file that declares its types, where one was taken. */
  at(file: string, version: string): Snapshot | undefined {
    return this.#taken.get(this.nameOf({ file, version })) ?? this.#taken.get(this.nameOf({ file: declarationOf(file), version }))
  }

  /** `text` with each name of a snapshot given as the file's. */
  static shown(text: string): string {
    return text.replace(VERSION_DIRECTORY, "")
  }

  /** `snapshot` and every snapshot it reaches. */
  static reachedFrom(snapshot: Snapshot): ReadonlyArray<Snapshot> {
    return reached(snapshot, (one) => one.imports.values())
  }

  /** `file` and the files it reaches, as they stand now. */
  take(file: string): Snapshot {
    const standing = new Map<string, Standing>()
    const importsOf = (one: string): Iterable<string> => {
      const known = standing.get(one) ?? this.#standing(one)
      standing.set(one, known)
      return known.imports.values()
    }
    const versions = new Map(reached(file, importsOf).map((one) =>
      [one, hashOf(reached(one, importsOf).toSorted().flatMap((other) => [other, standing.get(other)!.hashed]))] as const
    ))
    const snapshotOf = (one: string): Snapshot => {
      const version = versions.get(one)!
      const known = this.at(one, version)
      if (known !== undefined) return known
      const { imports, runs, text } = standing.get(one)!
      const led = new Map<string, Snapshot>()
      const snapshot = { file: one, version, text, imports: led, ...(runs === undefined ? {} : { runs }) }
      this.#taken.set(this.nameOf(snapshot), snapshot)
      for (const [specifier, target] of imports) led.set(specifier, snapshotOf(target))
      return snapshot
    }
    return snapshotOf(file)
  }

  #standing(file: string): Standing {
    const text = ts.sys.readFile(file) ?? ""
    const runs = declaredBy(file)
    const code = runs === undefined ? undefined : ts.sys.readFile(runs)
    const specifiers = [...specifiersOf(file, text), ...(runs === undefined || code === undefined ? [] : specifiersOf(runs, code))]
    return {
      text,
      hashed: `${text}${code ?? ""}`,
      ...(runs === undefined ? {} : { runs }),
      imports: new Map(specifiers.flatMap((specifier) => {
        const target = this.find(specifier, file)
        return target === undefined ? [] : [[specifier, target] as const]
      }))
    }
  }
}
