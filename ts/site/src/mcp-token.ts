/** The token of the site's MCP server: whoever holds it runs commands as the site's user (ADR-0092 item 17). */
import { Effect, Schema } from "effect"
import { FileSystem } from "effect/FileSystem"
import { randomBytes } from "node:crypto"
import * as path from "node:path"

export class TokenUnread extends Schema.TaggedError<TokenUnread>()("Site.McpTokenUnread", { file: Schema.String, detail: Schema.String }) {
  override get message(): string {
    return `the MCP token file ${this.file}: ${this.detail}`
  }
}

/** Adds `file`, one of the workspace at `root`, to its `.gitignore`, unless a line of it is that file already. */
const ignored = Effect.fn("McpToken.ignored")(function*(root: string, file: string) {
  const relative = path.relative(root, file)
  if (relative.startsWith("..") || path.isAbsolute(relative)) return
  const fs = yield* FileSystem
  const list = path.join(root, ".gitignore")
  const held = yield* fs.readFileString(list).pipe(Effect.orElseSucceed(() => ""))
  const line = `/${relative}`
  if (held.split(/\r?\n/).includes(line)) return
  yield* fs.writeFileString(list, `${held}${held === "" || held.endsWith("\n") ? "" : "\n"}${line}\n`)
})

/** The token `file` holds, made there where it does not exist, readable by its owner alone and ignored by the git of the workspace at `root`; a file that others may use is told in the log. */
export const tokenOf = Effect.fn("McpToken.tokenOf")(function*(root: string, file: string) {
  const fs = yield* FileSystem
  if (!(yield* fs.exists(file))) {
    yield* ignored(root, file)
    yield* fs.makeDirectory(path.dirname(file), { recursive: true })
    yield* fs.writeFileString(file, `${randomBytes(32).toString("base64url")}\n`, { flag: "wx", mode: 0o600 })
  }
  const mode = (yield* fs.stat(file)).mode & 0o777
  if ((mode & 0o077) !== 0) {
    yield* Effect.logWarning(`The MCP token file ${file} has mode ${mode.toString(8)}: another user of this machine who reads it has a shell as you. Run \`chmod 600 ${file}\``)
  }
  const token = (yield* fs.readFileString(file)).trim()
  return token === "" ? yield* new TokenUnread({ file, detail: "it is empty: remove it, and the next start of the site makes one" }) : token
}, (effect, _root, file) => Effect.catchTag(effect, "PlatformError", (error) => new TokenUnread({ file, detail: error.message })))

export * as McpToken from "./mcp-token.ts"
