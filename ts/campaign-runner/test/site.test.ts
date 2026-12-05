/**
 * The triage site a run's report links to: none where no workspace is named
 * and the environment states neither the site's URL nor its port, so no
 * default port is presented as the run's site; the stated URL, or the port on
 * the bound address, where the environment states one; the site the
 * workspace serves, its default port included, where one is named; a stated
 * URL that is no http(s) URL refused, naming the variable.
 */
import * as Effect from "effect/Effect"
import { describe, expect, it } from "vitest"
import { siteOf } from "../src/site.js"

const SITE = { publicUrl: "RIG_SITE_URL", bind: "RIG_SITE_BIND", port: "RIG_SITE_PORT", defaultPort: 5175 } as const

const site = (env: NodeJS.ProcessEnv, workspace: boolean) => Effect.runPromise(Effect.result(siteOf(SITE, env, workspace)))

describe("the site a run's report links to", () => {
  it("is none where no workspace is named and the environment states neither the URL nor the port", async () => {
    expect(await site({ RIG_SITE_BIND: "127.0.0.2", RIG_SITE_URL: " ", RIG_SITE_PORT: "" }, false)).toEqual(
      expect.objectContaining({ _tag: "Success", success: undefined })
    )
  })

  it("is the URL the environment states, or its port on the bound address, with no workspace named", async () => {
    expect(await site({ RIG_SITE_URL: "https://rig.example.org/" }, false)).toEqual(
      expect.objectContaining({ success: "https://rig.example.org" })
    )
    expect(await site({ RIG_SITE_PORT: "5390", RIG_SITE_BIND: "127.0.0.2" }, false)).toEqual(
      expect.objectContaining({ success: "http://127.0.0.2:5390" })
    )
  })

  it("is the site the named workspace serves, at its default port where nothing states another", async () => {
    expect(await site({}, true)).toEqual(expect.objectContaining({ success: "http://127.0.0.1:5175" }))
  })

  it("refuses a stated URL that is no http(s) URL, naming the variable", async () => {
    expect(await site({ RIG_SITE_URL: "ftp://rig.example.org" }, false)).toEqual(
      expect.objectContaining({ _tag: "Failure", failure: "RIG_SITE_URL is not an http(s) URL: ftp://rig.example.org" })
    )
  })
})
