/**
 * What the code of a workspace imports by name. A workspace holds no package
 * of its own, so each name it may import is offered, and resolves from the
 * module that offers it: in a session, in a campaign run and in a check alike.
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
