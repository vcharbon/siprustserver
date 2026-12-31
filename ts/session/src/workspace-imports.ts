/**
 * What the code of a workspace imports by name. A name that is offered
 * resolves from the module that offers it, and one that is not, or that the
 * offered package has no such module of, as the workspace itself has it: a
 * package of its own, an alias of its `tsconfig.json`. It is so in a session,
 * in a campaign run and in a check alike.
 */
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import type { OfferedPackage } from "./session-module.ts"

/** What is offered beside any pack's. */
export const GENERAL: ReadonlyArray<OfferedPackage> = [{ name: "effect", from: fileURLToPath(import.meta.url) }]

/** Whether `file` is one of the workspace at `root`, no package's. */
export const inWorkspace = (root: string, file: string): boolean => {
  const relative = path.relative(root, file)
  return !(relative.startsWith("..") || path.isAbsolute(relative) || relative.split(path.sep).includes("node_modules"))
}

/** The package a bare specifier names; undefined for a relative one, a path and a URL. */
export const packageOf = (specifier: string): string | undefined => {
  if (/^[./]|^\w+:/.test(specifier)) return undefined
  const [scope, name] = specifier.split("/")
  return scope!.startsWith("@") ? `${scope}/${name}` : scope
}

/** What of `packages` offers the import `specifier`: the package it names, or the module itself. */
export const offeredIn = (packages: ReadonlyArray<OfferedPackage>, specifier: string): OfferedPackage | undefined =>
  packages.find(({ name }) => name === specifier || name === packageOf(specifier))

/** The codes node gives an import that names nothing. */
const NOT_FOUND = new Set(["ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND", "ERR_PACKAGE_PATH_NOT_EXPORTED"])

/** Whether `error` says that an import names nothing. */
export const isNotFound = (error: unknown): boolean => error instanceof Error && NOT_FOUND.has((error as NodeJS.ErrnoException).code ?? "")

/** What `first` resolves to, or `second` where it finds nothing. */
export const orElse = <A>(first: () => A, second: () => A): A => {
  try {
    return first()
  } catch (error) {
    if (!isNotFound(error)) throw error
    return second()
  }
}
