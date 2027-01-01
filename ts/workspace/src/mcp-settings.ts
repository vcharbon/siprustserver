/**
 * The configuration file's `[mcp]` table, which turns on the site's MCP
 * server (ADR-0092 item 17): how long a lane and a session stay
 * unused, and the file that holds the token.
 */
import { decoderOf, refuse, tomlOf } from "@sip/rig/manifest-file"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import * as path from "node:path"
import type * as Layout from "./layout.js"

const UNITS = { s: "seconds", m: "minutes", h: "hours", d: "days" } as const

const TIME = /^([1-9]\d*)([smhd])$/

/** A length of time as the file states it. */
const Time = Schema.String.check(Schema.makeFilter((text) => TIME.test(text) || "a length of time such as 90s, 45m, 4h or 1d"))

const durationOf = (time: string): Duration.Duration => {
  const [, count, unit] = TIME.exec(time)!
  return Duration.fromInputUnsafe(`${Number(count)} ${UNITS[unit as keyof typeof UNITS]}`)
}

/** The times and the file a table that leaves them out stands for; the file is relative to the workspace. */
const DEFAULTS = { lane_idle: "4h", session_idle: "8h", token_file: ".siprig/mcp-token" } as const

export const Section = Schema.Struct({
  lane_idle: Schema.optionalKey(Time).annotateKey({ description: "How long a session keeps a lane that no run uses, such as 90s, 45m, 4h or 1d.", default: DEFAULTS.lane_idle }),
  session_idle: Schema.optionalKey(Time).annotateKey({ description: "How long a session stays with no call and nothing running.", default: DEFAULTS.session_idle }),
  token_file: Schema.optionalKey(Schema.String.check(Schema.isNonEmpty())).annotateKey({ description: "The file of the token, relative to the workspace or absolute, made when the site starts.", default: DEFAULTS.token_file })
})

export interface Settings {
  readonly laneIdle: Duration.Duration
  readonly sessionIdle: Duration.Duration
  /** Absolute. */
  readonly tokenFile: string
}

const tableOf = decoderOf(Schema.Struct({ mcp: Schema.optionalKey(Section) }))

/** The file of the token where the table names none, relative to the workspace. */
export const TOKEN_FILE = DEFAULTS.token_file

/** The configuration file's `text` with an `[mcp]` table: its commented one where it holds one, else one at its end. */
export const turnedOn = (text: string): string => {
  const on = text.replace(/^# \[mcp\]$/m, "[mcp]")
  return on === text ? `${text}\n[mcp]\n` : on
}

/** What the workspace at `layout` states of its MCP server; undefined where it has no `[mcp]` table. */
export const of = Effect.fn("McpSettings.of")(function*(layout: Layout.Base) {
  const fs = yield* FileSystem.FileSystem
  const text = yield* fs.readFileString(layout.config).pipe(Effect.mapError((error) => refuse([layout.config], error.message)))
  const { mcp } = yield* Effect.fromResult(
    tomlOf(text).pipe(
      Result.flatMap((raw) => {
        const { mcp } = raw as { readonly mcp?: unknown }
        return tableOf(mcp === undefined ? {} : { mcp })
      }),
      Result.mapError((reason) => refuse([layout.config], reason))
    )
  )
  if (mcp === undefined) return undefined
  return {
    laneIdle: durationOf(mcp.lane_idle ?? DEFAULTS.lane_idle),
    sessionIdle: durationOf(mcp.session_idle ?? DEFAULTS.session_idle),
    tokenFile: path.resolve(layout.root, mcp.token_file ?? TOKEN_FILE)
  } satisfies Settings
})
