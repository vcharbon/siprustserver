/**
 * The sentences several commands' help shares: what a class of a report means,
 * read off its format's own annotation, and where a run's files are.
 */
import * as Schema from "effect/Schema"

/** The widest line a help description prints. */
const WIDTH = 100

/** `text` in lines of at most {@link WIDTH} characters, broken at its spaces. */
export const wrapped = (text: string): string =>
  text.split(" ").reduce<ReadonlyArray<string>>((lines, word) => {
    const last = lines.at(-1)
    return last !== undefined && last.length + 1 + word.length <= WIDTH
      ? [...lines.slice(0, -1), `${last} ${word}`]
      : [...lines, word]
  }, []).join("\n")

/** What `schema` says of itself: the description its published JSON Schema carries. */
export const meaning = (schema: Schema.Top): string => Schema.resolveAnnotations(schema)?.description ?? ""

/** Where a run's files are, and what prints their formats. */
export const RUN_FILES = wrapped(
  "A run's files are in run<id>/ under the capture's directory of the session tree: campaign.json, whose " +
    "`passed` is each cell's pass, and one directory per cell. `pivot-schema schema --help` says what the files of a " +
    "cell are, `pivot-schema schema <format>` says what each field of one means."
)
