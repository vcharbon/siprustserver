/**
 * How a box-wide lock is named after a value it stands for: a file two
 * collectors would both write, a queue two would both drain. The name is the
 * value's own, so whoever takes the lock from the value takes the same one:
 * the value's file-safe characters, its last {@link SHOWN} at most, then a
 * digest of the whole, so no two values share a name.
 */
import { createHash } from "node:crypto"

const SHOWN = 80

/** The name of the lock on `value`. */
export const onValue = (value: string): string =>
  `${value.replace(/[^\w.-]+/g, "_").slice(-SHOWN)}-${createHash("sha256").update(value).digest("hex").slice(0, 8)}`
