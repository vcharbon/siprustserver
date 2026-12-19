/**
 * The campaigns a pack declares in its manifest (`@sip/rig` `Pack`,
 * `[campaign.<name>]`), as the base's site and its campaign run read them
 * (`@sip/workspace` `Campaigns.Base`): each its own page and run history, its
 * title its name where it states none, its case sources those a run reads
 * where it names none, its lanes those a run takes where it names none (every
 * lane where it states none), no tag allowed and no setup of its own, in the
 * manifest's order. A pack declaring none has the one campaign a run naming
 * none records, under the pack's name.
 */
import type * as Pack from "@sip/rig/pack"
import * as Campaigns from "@sip/workspace/campaigns"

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

/** The campaign `name` among those `manifest` declares, or why it is none, naming those it declares. */
export const namedOf = (manifest: Pack.Pack, name: string): Campaigns.Base | string => {
  const declared = declaredOf(manifest)
  if (declared.length === 0) return `no campaign ${name}: the pack ${manifest.name} declares none`
  return declared.find((one) => one.name === name) ?? Campaigns.unknownReason(name, declared)
}

export * as BaseCampaigns from "./base-campaigns.ts"
