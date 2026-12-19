/**
 * The media view paints with the site's tokens alone (UI-STYLE.md § Colour):
 * its rules name no colour, and every token they reach is defined for the
 * light scheme and both dark ones.
 */
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

const css = (relative: string): string => readFileSync(fileURLToPath(new URL(relative, import.meta.url)), "utf8")

const site = css("../src/styles.css")
const ladder = css("../../viewer-core/src/components/ladder.css")

/** The rules whose selector names a media class, as `selector { body }` text. */
const mediaRules = (sheet: string): readonly string[] =>
  [...sheet.matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .filter((match) => /\.(fv-media|media-|call-media)/.test(match[1] ?? ""))
    .map((match) => match[0])

/** The body of the token block a selector opens, light or dark. */
const block = (sheet: string, selector: RegExp): string => {
  const start = sheet.search(selector)
  expect(start).toBeGreaterThanOrEqual(0)
  return sheet.slice(start, sheet.indexOf("}", start))
}

const SCHEMES = [/^:root \{/m, /:root:not\(\[data-theme="light"\]\) \{/, /^:root\[data-theme="dark"\] \{/m]

describe("the media view's colours", () => {
  const rules = [...mediaRules(site), ...mediaRules(ladder)]

  it("has rules in both sheets", () => {
    expect(mediaRules(site).length).toBeGreaterThan(0)
    expect(mediaRules(ladder).length).toBeGreaterThan(0)
  })

  it("names no literal colour", () => {
    for (const rule of rules) expect(rule).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(|\b(red|green|orange|white|black)\b/)
  })

  it("reaches site tokens defined in the light scheme and in both dark ones", () => {
    const fvMedia = /--fv-media:\s*var\((--[a-z0-9-]+)\)/.exec(ladder)?.[1]
    expect(fvMedia).toBeDefined()
    const ladderTokens = new Map(
      [...block(ladder, /^:root \{/m).matchAll(/(--fv-[a-z0-9-]+):\s*var\((--[a-z0-9-]+)\)/g)].map((match) => [match[1]!, match[2]!])
    )
    const used = new Set(rules.flatMap((rule) => [...rule.matchAll(/var\((--[a-z0-9-]+)\)/g)].map((match) => match[1]!)))
    const light = block(site, /^:root \{/m)
    const isColour = (token: string): boolean => new RegExp(`${token}:\\s*(#|rgba?\\()`).test(light)
    const siteTokens = [...used].map((token) => ladderTokens.get(token) ?? token).filter(isColour)
    expect(siteTokens).toContain(fvMedia)
    expect(siteTokens).toEqual(expect.arrayContaining(["--ok", "--warn", "--nok", "--sel"]))
    for (const scheme of SCHEMES) {
      const defined = block(site, scheme)
      for (const token of siteTokens) expect(defined, `${token} in ${scheme}`).toContain(`${token}:`)
    }
  })
})
