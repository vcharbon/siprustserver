/**
 * The campaigns the base's site and its campaign run read (`@sip/workspace`
 * `Campaigns.Base`), each its own page and run history: those the pack
 * declares in its manifest (`@sip/rig` `Pack`, `[campaign.<name>]`), then
 * those of the workspace's configuration file, which stand in place of the
 * pack's of the same name. A title is the name where none is stated, the
 * lanes every lane. A pack's campaign allows no tag and has no setup of its
 * own; the workspace's states both, and its cases are files and globs from
 * the workspace's root. Where there is none, a run naming none is recorded
 * under the pack's name.
 */
import type * as Pack from "@sip/rig/pack"
import * as Campaigns from "@sip/workspace/campaigns"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as nodeFs from "node:fs"
import * as path from "node:path"
import { configOf, layoutOf } from "./base-workspace.ts"

/** Every campaign `manifest` declares, in its order; none where it declares none. */
export const declaredOf = (manifest: Pack.Pack): ReadonlyArray<Campaigns.Base> =>
  Object.entries(manifest.campaign ?? {}).map(([name, stated]) => ({
    name,
    title: stated.title ?? name,
    cases: stated.sources,
    lanes: stated.lanes ?? null,
    allow: [],
    setup: []
  }))

/** Every campaign of the workspace at `root`, none where there is no workspace, its cases as its file states them; or why the file does not read. */
const ofWorkspace = Effect.fn("BaseCampaigns.ofWorkspace")(function*(root: string | undefined) {
  if (root === undefined) return []
  const layout = layoutOf(root)
  const held = yield* (yield* FileSystem.FileSystem).exists(layout.config).pipe(Effect.orElseSucceed(() => false))
  if (!held) return []
  const { campaign = {} } = yield* Effect.mapError(configOf(layout), ({ reason }) => reason)
  return Object.entries(campaign).map(([name, stated]): Campaigns.Base => ({
    name,
    title: stated.title ?? name,
    cases: stated.cases,
    lanes: stated.lanes ?? null,
    allow: stated.allow ?? [],
    setup: stated.setup ?? []
  }))
})

const merged = (manifest: Pack.Pack, own: ReadonlyArray<Campaigns.Base>): ReadonlyArray<Campaigns.Base> => [
  ...declaredOf(manifest).filter(({ name }) => !own.some((one) => one.name === name)),
  ...own
]

/** The campaigns of `manifest` and of the workspace at `root`, or why the workspace's do not read. */
export const definedOf = (manifest: Pack.Pack, root: string | undefined) => Effect.map(ofWorkspace(root), (own) => merged(manifest, own))

/** The files that `cases`, files and globs from `root`, name, absolute; or the one that names none. */
export const filesOf = (root: string, cases: ReadonlyArray<string>) =>
  Effect.forEach(cases, (one) =>
    Effect.flatMap(Effect.sync(() => nodeFs.globSync(one, { cwd: root }).sort()), (files) =>
      files.length === 0 ? Effect.fail(`${one} names no file under ${root}`) : Effect.succeed(files.map((file) => path.resolve(root, file))))
  ).pipe(Effect.map((files) => [...new Set(files.flat())]))

/** The campaign `name` as a run takes it, the workspace's cases as the files they name; or why it is none, naming those there are. */
export const namedOf = Effect.fn("BaseCampaigns.namedOf")(function*(manifest: Pack.Pack, root: string | undefined, name: string) {
  const own = yield* ofWorkspace(root)
  const mine = own.find((one) => one.name === name)
  if (root !== undefined && mine !== undefined) return { ...mine, cases: yield* filesOf(root, mine.cases) }
  const defined = merged(manifest, own)
  if (defined.length === 0) return yield* Effect.fail(`no campaign ${name}: neither the pack ${manifest.name} nor the workspace declares one`)
  return defined.find((one) => one.name === name) ?? (yield* Effect.fail(Campaigns.unknownReason(name, defined)))
})

export * as BaseCampaigns from "./base-campaigns.ts"
