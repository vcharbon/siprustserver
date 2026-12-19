/**
 * A replay's PREPARER PARAMETERS on a command line: `--param k=v`, repeatable,
 * each handed to the lane's preparer over its manifest's own (`@sip/rig`
 * `PreparerRun`). The key is a name; the value is everything after the first
 * `=`, empty included. A key stated twice is refused, so a line never says
 * two things of one parameter.
 */
import { Flag } from "effect/unstable/cli"

/** The flag: `k=v`, repeatable. */
export const paramFlag = Flag.string("param").pipe(
  Flag.withDescription("A parameter handed to the lane's preparer, `key=value` (repeatable)"),
  Flag.atLeast(0)
)

const KEY = /^[A-Za-z_][A-Za-z0-9_-]*$/

/** The parameters `stated` names, by key, or why one of them is not `key=value` or names a key twice. */
export const paramsOf = (
  stated: ReadonlyArray<string>
): { readonly params: Readonly<Record<string, string>> } | { readonly refused: string } => {
  const params: Record<string, string> = {}
  for (const one of stated) {
    const at = one.indexOf("=")
    const key = at < 0 ? one : one.slice(0, at)
    if (at < 0 || !KEY.test(key)) return { refused: `--param ${one}: not key=value, the key a letter or _ then letters, digits, _ or -` }
    if (Object.hasOwn(params, key)) return { refused: `--param ${key} is stated twice` }
    params[key] = one.slice(at + 1)
  }
  return { params }
}

/** `params` where it names any, else nothing: what an options record or a request's knobs carry. */
export const statedParams = (params: Readonly<Record<string, string>>): { readonly params?: Readonly<Record<string, string>> } =>
  Object.keys(params).length === 0 ? {} : { params }
