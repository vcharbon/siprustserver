/** The three tools of the MCP server: what an agent reads of each, and what each answers (ADR-0092 items 1 to 4, appendix §1). */
import { DEFAULT_WAIT_S, MAX_WAIT_S } from "@sip/session/protocol"
import { Context, Effect, Layer, Schema } from "effect"
import { McpSchema, McpServer, Tool } from "effect/unstable/ai"
import type { McpSessions } from "./mcp-sessions.ts"
import { McpText } from "./mcp-text.ts"

const RUN_CODE = `Runs TypeScript on the test rig, in a session: a process that keeps your top-level variables, functions and types for the next calls, under their types.
Start with \`help()\`, the functions of this rig and how the code is written, and \`examples()\`, code to start from. Both give text, without \`yield*\`. For several, \`print(help("run", "lanes"), examples("run"))\`: only what is printed and the last expression are shown.
The code is the body of an Effect generator: write \`yield* effect\` at the top level, and no \`await\`. The value of the call is its last expression. TypeScript checks the code first.
The answer is one of:
- Rejected: the check failed, with the place of each error. Nothing ran.
- Failed: the error, and what to do next. The variables set before it stay.
- Done: what the code printed, its value and the names it set.
- Running: the wait passed first and the code goes on under the id it states. Read it later by that id. Waiting for a call that still runs answers so too, with the id of that call.
- Job: a job started, with its number and its page. It outlives the session.
Every answer names its session. Give that id to the next call, or it opens a new session with none of your variables.
Code goes on when the connection is lost. Only \`stop\` ends it. To find it again, call with the session \`?\`: the answer lists the sessions that run, each with its last call. In that session, \`calls()\` says how each call went and \`output("r1")\` what it printed.`

const BASH = `Runs a shell command in the root of the workspace, a git repository: its cases, shapes and lanes are files there. A file is the only way to keep a case, so write it here, commit it, and load it with \`run_code\`.
It answers Done with the exit code and the output, cut at 20,000 characters, or Running with an id when the wait passes first: the command goes on, and \`run_code\` in the session it names reads it by that id.
Without a session it runs in \`s-bash\`, which every such command shares: \`calls()\` there finds a command whose answer was lost. No directory and no shell variable stays from one command to the next. For a script, the image of the rig has \`node\` and no \`python3\`.`

const STOP = `Ends what still runs. The target is one of:
- \`r12\`, a call of \`session\`: its code is interrupted, and the variables it had set stay
- \`s-7f3a\`, a session with all it runs: its variables are lost
- \`lane:<name>\`, a lane that a session keeps standing: it is given back
- \`job:812\`, a job`

const session = (what: string) => Schema.optionalKey(Schema.String.annotate({ description: what }))

const wait = Schema.optionalKey(Schema.Finite.annotate({ description: `Seconds to wait for the end before the answer is Running: ${DEFAULT_WAIT_S} by default, ${MAX_WAIT_S} at most.` }))

const RunCode = Schema.Struct({
  code: Schema.String.annotate({ description: "The TypeScript to run." }),
  session: session("The id of the session to run in, as an earlier answer states it. Without it, a new session opens."),
  wait
})

const Stop = Schema.Struct({
  target: Schema.String.annotate({ description: "What to end." }),
  session: session("The session of the call to end.")
})

const Bash = Schema.Struct({
  command: Schema.String.annotate({ description: "The command line, run by bash." }),
  session: session("The id of the session to run in, `s-bash` by default."),
  wait
})

type Refused = { readonly _tag: string; readonly message: string; readonly next?: string }

const resultOf = (text: string, isError = false) => new McpSchema.CallToolResult({ isError, content: [{ type: "text", text }] })

/** A tool taking `input`, answering the text of `run`; what `run` fails or breaks with is a result an agent reads, never an error of the protocol. */
const toolOf = <S extends Schema.ConstraintDecoder<unknown>, R>(
  name: string,
  description: string,
  input: S,
  run: (input: S["Type"]) => Effect.Effect<string, Refused, R>
) =>
  Effect.gen(function*() {
    const server = yield* McpServer.McpServer
    const context = yield* Effect.context<R>()
    const inputSchema = yield* Schema.decodeUnknownEffect(McpSchema.ToolJsonSchema)(Tool.getJsonSchemaFromSchema(input)).pipe(Effect.orDie)
    yield* server.addTool({
      tool: new McpSchema.Tool({ name, description, inputSchema }),
      annotations: Context.empty(),
      handle: (sent) =>
        Schema.decodeUnknownEffect(input)(sent ?? {}).pipe(
          Effect.flatMap(run),
          Effect.map((text) => resultOf(text)),
          Effect.catch((error: Refused) => Effect.succeed(resultOf(McpText.errorText(error), true))),
          Effect.catchDefect((defect) => Effect.succeed(resultOf(`the site broke on this call: ${defect instanceof Error ? defect.message : String(defect)}`, true))),
          Effect.provideContext(context)
        )
    })
  })

/** The tools over `sessions`, on the server; a job's page is a link under `site`. */
export const layer = (sessions: McpSessions.Interface, site: string) =>
  Layer.effectDiscard(
    Effect.gen(function*() {
      yield* toolOf("run_code", RUN_CODE, RunCode, (call) => Effect.map(sessions.run(call), (answer) => McpText.answerText(answer, site, call.wait)))
      yield* toolOf("stop", STOP, Stop, (call) => Effect.map(sessions.stop(call), (stopped) => (typeof stopped === "string" ? stopped : McpText.stoppedText(stopped))))
      yield* toolOf("bash", BASH, Bash, (call) => Effect.map(sessions.shell(call), (answer) => McpText.shellText(answer, site, call.wait)))
    })
  )

export * as McpTools from "./mcp-tools.ts"
