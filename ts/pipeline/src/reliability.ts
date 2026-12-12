/**
 * The reliability headers of RFC 3262 read off their values, one reading for
 * every consumer: a provisional's RSeq, a PRACK's RAck, and whether a
 * provisional's Require makes it reliable.
 */

/** A RAck's three fields (RFC 3262 §7.2): the RSeq it acknowledges, and the CSeq number and method of the request that drew it. */
export interface RAck {
  readonly rseq: number
  readonly cseq: number
  /** The method, as written: a token (RFC 3261 §25.1), compared case-sensitively (§7.1). */
  readonly method: string
}

/** The largest RSeq or CSeq number a 32-bit unsigned field holds (RFC 3262 §7.1, RFC 3261 §8.1.1.5). */
const MAX_NUMBER = 2 ** 32 - 1

const DIGITS = /^\d+$/

/** A token (RFC 3261 §25.1). */
const TOKEN = /^[A-Za-z0-9\-.!%*_+`'~]+$/

/** The number `text` states as 1*DIGIT, at most 2**32 - 1; undefined otherwise. */
export const responseNumberOf = (text: string): number | undefined => {
  const trimmed = text.trim()
  if (!DIGITS.test(trimmed)) return undefined
  const value = Number(trimmed)
  return value <= MAX_NUMBER ? value : undefined
}

/** A RAck value's fields, `response-num LWS CSeq-num LWS Method` (RFC 3262 §7.2); undefined where one is missing, unreadable or followed by more. */
export const rackOf = (value: string): RAck | undefined => {
  const [rseqText = "", cseqText = "", method = "", ...rest] = value.trim().split(/\s+/)
  const rseq = responseNumberOf(rseqText)
  const cseq = responseNumberOf(cseqText)
  if (rseq === undefined || cseq === undefined || !TOKEN.test(method) || rest.length > 0) return undefined
  return { rseq, cseq, method }
}

/** Whether the Require values `require` list the `100rel` option tag, which makes a 101-199 carrying an RSeq reliable (RFC 3262 §3). */
export const requiresReliability = (require: ReadonlyArray<string>): boolean =>
  require.some((value) => value.split(",").some((tag) => tag.trim().toLowerCase() === "100rel"))
