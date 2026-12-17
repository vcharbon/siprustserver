/**
 * A SIP header's canonical name: lowercased, a compact form resolved to the
 * header it names (RFC 3261 §7.3.3), the spelling every reading of a header
 * keys and groups by.
 */

/**
 * The compact forms of header names (RFC 3261 §7.3.3, §20), and those the RFCs
 * defining the header state: RFC 3515 (r), RFC 3892 (b), RFC 6665 (o, u),
 * RFC 4028 (x), RFC 8224 (y), RFC 3841 (a, j, d).
 */
const COMPACT: Readonly<Record<string, string>> = {
  v: "via",
  i: "call-id",
  f: "from",
  t: "to",
  m: "contact",
  l: "content-length",
  c: "content-type",
  e: "content-encoding",
  s: "subject",
  k: "supported",
  r: "refer-to",
  b: "referred-by",
  o: "event",
  u: "allow-events",
  x: "session-expires",
  y: "identity",
  a: "accept-contact",
  j: "reject-contact",
  d: "request-disposition"
}

/** The canonical (lowercase, compact-form-resolved) spelling of a header name. */
export const canonical = (name: string): string => {
  const lower = name.trim().toLowerCase()
  return COMPACT[lower] ?? lower
}
