/** A checked snippet made a function, and the way back from its stack frames to the agent's text. */
import { SourceMap } from "node:module"
import * as vm from "node:vm"
import type * as Effect from "effect/Effect"
import ts from "typescript"
import { type Position, positionOf, type Read, RUN, runText } from "./snippet.ts"

/** The live accessors of the variables a call declares: reading one that is not set throws. */
export type Variables = Record<string, unknown>

export type Body = () => Generator<Effect.Effect<unknown, unknown>, unknown, never>

export interface Compiled {
  /** The generator over the modules `require` gives, its variables given to `register` before its first statement. */
  readonly run: (require: (specifier: string) => unknown, register: (variables: Variables) => void) => Body
  /** The place in the snippet of a stack frame's line and column. */
  readonly placeOf: (line: number, column: number) => Position
}

/** The file name call `number`'s frames carry. */
export const fileNameOf = (number: number): string => `session:r${number}`

const OPTIONS: ts.CompilerOptions = { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.CommonJS, sourceMap: true }

/** `snippet` as call `number`: `header` imports the names other calls set, `values` are those it sets. */
export const compiled = (number: number, snippet: Read, header: string, values: ReadonlyArray<string>): Compiled => {
  const module = runText(snippet, header, values)
  const { outputText, sourceMapText } = ts.transpileModule(module.text, { compilerOptions: OPTIONS, fileName: "snippet.ts" })
  const map = new SourceMap(JSON.parse(sourceMapText!) as ConstructorParameters<typeof SourceMap>[0])
  const lines = module.text.split("\n")
  const define = vm.compileFunction(outputText.replace(/\/\/# sourceMappingURL=.*\s*$/, ""), ["require", "exports"], { filename: fileNameOf(number) })
  return {
    run: (require, register) => {
      const exports: Record<string, unknown> = {}
      define(require, exports)
      return (exports[RUN] as (register: (variables: Variables) => void) => Body)(register)
    },
    placeOf: (line, column) => {
      const entry = map.findEntry(line - 1, column - 1)
      if (!("originalLine" in entry)) return { line: 1, column: 1 }
      const before = lines.slice(0, entry.originalLine).reduce((sum, one) => sum + one.length + 1, 0)
      return positionOf(snippet.code, module.originOf(before + entry.originalColumn))
    }
  }
}
