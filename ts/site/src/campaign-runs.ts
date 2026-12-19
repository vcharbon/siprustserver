/**
 * The CAMPAIGN RUNS the site reads, as its pack's store holds them: each a
 * campaign run (`@sip/store` `CampaignResults`) with what the pack
 * states of it beside it — the labels its header shows after its
 * environment, branch and seed, what each case it compiled says of itself,
 * and, where its seed left objects, the link of each. A case result's kept
 * cell is named by the lane run's bundle it lies under. The pack fills the
 * service (`Service`) over its own store.
 */
import type { Checked } from "@sip/campaign-runner/cell"
import type { CampaignResults as Results, CampaignRuns as StoreRuns } from "@sip/store"
import * as Context from "effect/Context"
import type * as Effect from "effect/Effect"
import type { SqlError } from "effect/unstable/sql/SqlError"

/** What a case says of itself, as the newest run that compiled it states it. */
export interface About {
  readonly title: string
  readonly description: string | null
  /** Its labels, each once, in the order the pack states them. */
  readonly groups: ReadonlyArray<string>
  /** The campaign tags it carries. */
  readonly tags: ReadonlyArray<string>
  /** The case file it was compiled from; null where the run kept none. */
  readonly source: { readonly file: string; readonly text: string } | null
  /** What it uses, by role and label; `object` names the seed's object a link is made to, null where none is. */
  readonly uses: ReadonlyArray<{ readonly role: string; readonly label: string; readonly object: string | null }>
  /** What each sub-case checks, passing or not, by sub-case; {} where the run kept none. */
  readonly checked: Readonly<Record<string, ReadonlyArray<Checked>>>
}

/** A campaign run as the site reads it. */
export interface Run extends Results.CampaignRun {
  /** The labels its header shows after its environment, branch and seed, by name; a null value is not shown. */
  readonly labels: ReadonlyArray<readonly [string, string | null]>
  /** What each case it compiled says of itself, by `ref`. */
  readonly about: Readonly<Record<string, About>>
  /** The link of the object `name` its seed left, on `base` where one is stated; absent where the run was not seeded with links. */
  readonly linkOf?: ((name: string, base: string | undefined) => string | null) | undefined
}

/** A case result's kept cell: its directory under the lane run's bundle, the case result it is, and its run row's lane. */
export interface KeptCell {
  readonly cell: string
  readonly runId: number
  readonly caseId: string
  readonly lane: string
}

/** The latest `limit` runs, as the store selects them (`@sip/store` `CampaignRuns.LatestOptions`). */
export type LatestOptions = StoreRuns.LatestOptions

/** Which runs a read answers: the latest ({@link LatestOptions}), or those `ids` names. */
export type HeaderOptions = LatestOptions | { readonly ids: ReadonlyArray<number> }

/**
 * How much of each run a read loads; absent, all of it. `lines`, `caseIds`,
 * `ref` and `results` as the store reads them (`@sip/store`
 * `CampaignRuns.ReadScope`); `about`: `described` reads what the pages list
 * of a case (no source, no checks), `none` nothing.
 */
export interface ReadScope extends Omit<StoreRuns.ReadScope, "about"> {
  readonly about?: "full" | "described" | "none"
}

export type ReadOptions = HeaderOptions & ReadScope

/** `options` as the store reads them, a `described` about read without the top-level keys `heavy` names. */
export const storeOptionsOf = (options: ReadOptions, heavy: ReadonlyArray<string>): StoreRuns.ReadOptions => {
  const { about, ...rest } = options
  return about === "none" ? { ...rest, about: false } : about === "described" ? { ...rest, about: { omit: heavy } } : rest
}

/** A campaign run without its results or what its cases say: its header labels beside the store's header. */
export interface Header extends StoreRuns.RunHeader {
  /** The labels its header shows after its environment, branch and seed, by name; a null value is not shown. */
  readonly labels: ReadonlyArray<readonly [string, string | null]>
}

export interface Interface {
  /** Every campaign the store holds a run of. */
  readonly captures: Effect.Effect<ReadonlyArray<string>, SqlError>
  /** The campaign's runs `options` names, newest first, each with what `options` scopes of it. */
  readonly read: (capture: string, options: ReadOptions) => Effect.Effect<ReadonlyArray<Run>, SqlError>
  /** The same runs as headers. */
  readonly headers: (capture: string, options: HeaderOptions) => Effect.Effect<ReadonlyArray<Header>, SqlError>
  /** The status and outcome of each case result of the lane runs `runIds` (`@sip/store` `CampaignRuns.outcomes`). */
  readonly outcomes: StoreRuns.Interface["outcomes"]
  /** The runs holding a result of a case ref (`@sip/store` `CampaignRuns.refRuns`). */
  readonly refRuns: StoreRuns.Interface["refRuns"]
  /** The environments that wrote the campaign's runs, the latest writer first. */
  readonly envs: (capture: string) => Effect.Effect<ReadonlyArray<string>, SqlError>
  /** Every case result of the lane run whose bundle is `bundlePath`: its kept cell, by name. */
  readonly keptCells: (bundlePath: string) => Effect.Effect<ReadonlyArray<KeptCell>, SqlError>
}

export class Service extends Context.Service<Service, Interface>()("@sip/site/CampaignRuns") {}

export * as CampaignRuns from "./campaign-runs.ts"
