/** The answers of the MCP tools as an agent reads them: the case first, then what the call printed and gave. */
import type { Answer, Stopped } from "@sip/session"

const section = (title: string, text: string): ReadonlyArray<string> => (text.trim() === "" ? [] : [`${title}:`, text.trimEnd()])

const setOf = (names: ReadonlyArray<string>): string => (names.length === 0 ? "" : `, set ${names.join(", ")}`)

/** The first line: what happened, then the session and the variables the call set. */
const headOf = (what: string, answer: Answer): string => `${what} (session ${answer.session}${"names" in answer ? setOf(answer.names) : ""})`

const goingOn = (session: string, id: string): string =>
  `It goes on. With run_code in session ${session}, \`print(output("${id}"))\` shows what it printed and \`yield* wait("${id}")\` waits for its end. ` +
  `stop with target ${id} and session ${session} ends it.`

const lines = (all: ReadonlyArray<string>): string => all.join("\n")

const answerText = (answer: Answer, site: string): string => {
  const printed = section("printed", answer.printed)
  switch (answer._tag) {
    case "Rejected":
      return lines([headOf("Rejected, nothing ran", answer), ...answer.errors.map(({ column, line, message }) => `${line}:${column} ${message}`)])
    case "Failed": {
      const { defect, message, next, tag } = answer.error
      return lines([headOf(defect ? "Failed, the code broke" : "Failed", answer), `${tag}: ${message}`, ...(next === undefined ? [] : [`next: ${next}`]), ...printed])
    }
    case "Done":
      return lines([headOf("Done", answer), ...printed, ...(answer.value === "undefined" ? [] : section("value", answer.value))])
    case "Running":
      return lines([
        headOf(`Running ${answer.id} since ${answer.since}`, answer),
        ...(answer.progress === undefined ? [] : [`progress: ${answer.progress}`]),
        ...printed,
        goingOn(answer.session, answer.id)
      ])
    case "Job":
      return lines([headOf(`Job ${answer.id}, a ${answer.kind}`, answer), `page: ${new URL(answer.page, site)}`, ...printed])
  }
}

/** The answer of a shell command: how it ended, then its output as it is. */
const shellText = (answer: Answer, site: string): string =>
  answer._tag === "Done" ? lines([`Done, ${answer.value} (session ${answer.session})`, answer.printed.trimEnd()]) : answerText(answer, site)

const stoppedText = ({ names, said, session }: Stopped): string => `${said} (session ${session}${setOf(names)})`

/** An error of a tool: its tag, its message and what to do next. */
const errorText = (error: { readonly _tag: string; readonly message: string; readonly next?: string }): string =>
  lines([`${error._tag}: ${error.message}`, ...(error.next === undefined ? [] : [`next: ${error.next}`])])

export const McpText = { answerText, shellText, stoppedText, errorText }
