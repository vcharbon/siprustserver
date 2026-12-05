/**
 * The triage site a run's report links to: the public URL the run's
 * environment derives under the pack's site variables (`@sip/workspace`
 * `public-url.ts`) where a workspace is named or the environment states the
 * site's URL or port, else none, so that no default port is taken for a site
 * that holds the run; or why the stated setting is refused.
 */
import * as PublicUrl from "@sip/workspace/public-url"
import * as Effect from "effect/Effect"

/** Whether `env` states a value of `name`: an empty one states none. */
const states = (env: NodeJS.ProcessEnv, name: string): boolean => (env[name]?.trim() ?? "") !== ""

/**
 * The site's public URL off `env` under `site`'s variables, where `workspace`
 * holds (the site the workspace serves) or `env` states its URL or its port;
 * undefined where neither does; the reason its setting is refused.
 */
export const siteOf = (site: PublicUrl.SiteVariables, env: NodeJS.ProcessEnv, workspace: boolean): Effect.Effect<string | undefined, string> =>
  workspace || states(env, site.publicUrl) || states(env, site.port)
    ? PublicUrl.fromEnv(site, env).pipe(Effect.mapError((e) => e.reason))
    : Effect.succeed(undefined)
