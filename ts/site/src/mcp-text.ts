/** The answers of the MCP tools as an agent reads them: the case first, then what the call printed and gave. */
import type { Answer, Stopped } from "@sip/session"
import { MAX_WAIT_S } from "@sip/session/protocol"

const section = (title: string, text: string): ReadonlyArray<string> => (text.trim() === "" ? [] : [`${title}:`, text.trimEnd()])

const setOf = (names: ReadonlyArray<string>): string => (names.length === 0 ? "" : `, set ${names.join(", ")}`)

/** The first line: what happened, then the session and the variables the call set. */
const headOf = (what: string, answer: Answer): string => `${what} (session ${answer.session}${"names" in answer ? setOf(answer.names) : ""})`

/** What to do with a call that goes on; `asked` is the wait its caller stated, in seconds. */
const goingOn = (session: string, id: string, asked: number | undefined): string =>
  `It goes on${asked !== undefined && asked > MAX_WAIT_S ? `: this call waited ${MAX_WAIT_S} s, the most one may` : ""}. ` +
  `With run_code in session ${session}, \`print(output("${id}"))\` shows what it printed and \`yield* wait("${id}")\` waits for its end, ` +
  `as long as the \`wait\` of that run_code. stop with target ${id} and session ${session} ends it.`

/** The texts of the help that the code asked for and nobody saw, and how to see them. */
const notShown = ({ notShown: asked = [] }: Answer): ReadonlyArray<string> =>
  asked.length === 0 ? [] : [`not shown: ${asked.join(", ")}. An answer shows what is printed and the last expression: \`print(${asked.join(", ")})\``]

const lines = (all: ReadonlyArray<string>): string => all.join("\n")

/** The text of `answer`; a job's page is a link under `site`, and `asked` the wait the caller stated, in seconds. */
const answerText = (answer: Answer, site: string, asked?: number): string => {
  const printed = section("printed", answer.printed)
  switch (answer._tag) {
    case "Rejected":
      return lines([headOf("Rejected, nothing ran", answer), ...answer.errors.map(({ column, line, message }) => `${line}:${column} ${message}`)])
    case "Failed": {
      const { defect, message, next, tag } = answer.error
      return lines([headOf(defect ? "Failed, the code broke" : "Failed", answer), `${tag}: ${message}`, ...(next === undefined ? [] : [`next: ${next}`]), ...printed, ...notShown(answer)])
    }
    case "Done":
      return lines([headOf("Done", answer), ...printed, ...(answer.value === "undefined" ? [] : section("value", answer.value)), ...notShown(answer)])
    case "Running":
      return lines([
        headOf(`Running ${answer.id} since ${answer.since}`, answer),
        ...(answer.progress === undefined ? [] : [`progress: ${answer.progress}`]),
        ...printed,
        goingOn(answer.session, answer.id, asked)
      ])
    case "Job":
      return lines([headOf(`Job ${answer.id}, a ${answer.kind}`, answer), `page: ${new URL(answer.page, site)}`, ...printed, ...notShown(answer)])
  }
}

/** The answer of a shell command: how it ended, then its output as it is. */
const shellText = (answer: Answer, site: string, asked?: number): string =>
  answer._tag === "Done" ? lines([`Done, ${answer.value} (session ${answer.session})`, answer.printed.trimEnd()]) : answerText(answer, site, asked)

const stoppedText = ({ names, said, session }: Stopped): string => `${said} (session ${session}${setOf(names)})`

/** An error of a tool: its tag, its message and what to do next. */
const errorText = (error: { readonly _tag: string; readonly message: string; readonly next?: string }): string =>
  lines([`${error._tag}: ${error.message}`, ...(error.next === undefined ? [] : [`next: ${error.next}`])])

export const McpText = { answerText, shellText, stoppedText, errorText }
