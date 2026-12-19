/**
 * The environment's values in a target file's strings, read in one pass over
 * the text as written: `${VAR}` is the variable's value, `${VAR:-default}` its
 * value or, where it is unset or empty, the default, which holds no `{` and
 * no `}`; `$${` is a literal `${`. A value is never read again, so a value
 * holding `${W}` stays as it is. A `${VAR}` whose variable is unset or empty
 * refuses the whole value ({@link Unset}), and so does a `${` that opens
 * neither form ({@link Malformed}). A `$` outside these forms is kept as
 * written.
 */
import * as Result from "effect/Result"

const TOKEN = /\$\$\{|\$\{(?:([A-Za-z_][A-Za-z0-9_]*)(?::-([^{}]*))?\})?/g

/** The literal `${` a `$${` stands for. */
const OPENING = "${"

/** A reference to the variable `name`, unset or empty, with no default. */
export interface Unset {
  readonly _tag: "Unset"
  readonly name: string
}

/** A `${` at `at` (a 0-based offset in the string) that opens neither `${VAR}` nor `${VAR:-default}`. */
export interface Malformed {
  readonly _tag: "Malformed"
  readonly at: number
}

/** Why a string does not expand. */
export type Failure = Unset | Malformed

/** `text` with every reference resolved from `env`, or the first reference that does not resolve. */
export const expandText = (
  text: string,
  env: Readonly<Record<string, string | undefined>>
): Result.Result<string, Failure> => {
  let failure: Failure | undefined
  const out = text.replace(TOKEN, (token: string, name: string | undefined, fallback: string | undefined, at: number) => {
    if (token === `$${OPENING}`) return OPENING
    if (name === undefined) {
      failure ??= { _tag: "Malformed", at }
      return ""
    }
    const value = env[name]
    if (value !== undefined && value !== "") return value
    if (fallback !== undefined) return fallback
    failure ??= { _tag: "Unset", name }
    return ""
  })
  return failure === undefined ? Result.succeed(out) : Result.fail(failure)
}

/** The variables a reference is read from. */
export type Env = Readonly<Record<string, string | undefined>>

/** Why a value does not expand: the dotted key of the string at fault, and why. */
export interface KeyedFailure {
  readonly key: string
  readonly failure: Failure
}

/** What `keyed` says: `<dotted key>: ${VAR} is unset or empty`, or where the `${` it holds opens no reference. */
export const reasonOf = ({ key, failure }: KeyedFailure): string =>
  failure._tag === "Unset"
    ? `${key}: \${${failure.name}} is unset or empty`
    : `${key}: the \${ at offset ${failure.at} opens neither \${VAR} nor \${VAR:-default}; $\${ writes a literal \${`

/** Whether `node` is a table of keys: an object of no class (a date a TOML file states is kept whole). */
const isTable = (node: unknown): node is Readonly<Record<string, unknown>> =>
  typeof node === "object" && node !== null && [Object.prototype, null].includes(Object.getPrototypeOf(node))

/** Every string of `value`, at any depth of its arrays and tables, expanded from `env`; else the first string that does not, by its dotted key. */
export const expandAll = <A>(value: A, env: Env): Result.Result<A, KeyedFailure> => {
  const walk = (node: unknown, at: ReadonlyArray<string>): Result.Result<unknown, KeyedFailure> => {
    if (typeof node === "string") {
      return Result.mapError(expandText(node, env), (failure) => ({ key: at.join("."), failure }))
    }
    if (Array.isArray(node)) {
      const out: Array<unknown> = []
      for (const [i, item] of node.entries()) {
        const one = walk(item, [...at, String(i)])
        if (Result.isFailure(one)) return one
        out.push(one.success)
      }
      return Result.succeed(out)
    }
    if (isTable(node)) {
      const out: Record<string, unknown> = {}
      for (const [key, item] of Object.entries(node)) {
        const one = walk(item, [...at, key])
        if (Result.isFailure(one)) return one
        out[key] = one.success
      }
      return Result.succeed(out)
    }
    return Result.succeed(node)
  }
  return walk(value, []) as Result.Result<A, KeyedFailure>
}
