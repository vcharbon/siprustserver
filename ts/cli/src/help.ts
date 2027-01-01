/**
 * The sentences several commands' help shares: what a class of a report means,
 * read off its format's own annotation, and where a run's files are; and how a
 * command's help is laid out, its exit codes last.
 */
import * as Schema from "effect/Schema"
import { Command } from "effect/unstable/cli"

/** The widest line a help description prints. */
const WIDTH = 100

/** `text` in lines of at most `width` characters, broken at its spaces. */
export const wrapped = (text: string, width = WIDTH): string =>
  text.split(" ").reduce<ReadonlyArray<string>>((lines, word) => {
    const last = lines.at(-1)
    return last !== undefined && last.length + 1 + word.length <= width
      ? [...lines.slice(0, -1), `${last} ${word}`]
      : [...lines, word]
  }, []).join("\n")

/** What a command's exit code means, each of `codes` in turn: the section its help ends with. */
export const exits = (codes: Readonly<Record<number, string>>): string => {
  const gutter = Math.max(...Object.keys(codes).map((code) => code.length)) + 4
  const under = `\n${" ".repeat(gutter)}`
  return [
    "EXIT",
    ...Object.entries(codes).map(([code, means]) =>
      `  ${code}`.padEnd(gutter) + wrapped(means, WIDTH - gutter).replaceAll("\n", under))
  ].join("\n")
}

/** A command's help: `what` it does in one line, which the list of its parent's commands prints alone, then `sections`. */
export const described = (what: string, ...sections: ReadonlyArray<string>) =>
  <const Name extends string, Input, E, R, ContextInput>(
    command: Command.Command<Name, Input, ContextInput, E, R>
  ): Command.Command<Name, Input, ContextInput, E, R> =>
    command.pipe(Command.withDescription([what, ...sections].join("\n\n")), Command.withShortDescription(what))

/** What `schema` says of itself: the description its published JSON Schema carries. */
export const meaning = (schema: Schema.Top): string => Schema.resolveAnnotations(schema)?.description ?? ""

/** Where a run's files are, and what prints their formats. */
export const RUN_FILES = wrapped(
  "A run's files are in run<id>/ under the capture's directory of the session tree: campaign.json, whose " +
    "`passed` is each cell's pass, and one directory per cell. `pivot-schema schema --help` says what the files of a " +
    "cell are, `pivot-schema schema <format>` says what each field of one means."
)
