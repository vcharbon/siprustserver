/**
 * The messages an RFC MUST protects for one header, which no system's
 * header-delta file may declare away: a header the RFC requires on a
 * response, left off there (`lost`, or `moved` with the capture's alone), and
 * one it marks not applicable on a message, stated there (`relayed-onward`,
 * or `moved` with the replay's alone). A deployment's header policy carries
 * them: a declaration whose every row one protects refuses to load, and a
 * declaration of a status class never covers the one status protected in it.
 */
import type { ProtectedMessage } from "@sip/delta-rules/header-deltas"

/** The advertisements RFC 3261 §20 Tables 2 and 3 mark not applicable on an ACK and on a CANCEL. */
const NOT_ON_ACK_OR_CANCEL = ["allow", "accept", "accept-encoding", "accept-language"]

/**
 * The Retry-After of §14.2 is owed on the 500 a re-INVITE glare draws; a
 * response message names no dialog state, so every 500 to INVITE is protected.
 */
export const HEADER_MUSTS: ReadonlyArray<ProtectedMessage> = [
  { header: "allow", breach: "left-off", status: 405, rfc: "RFC 3261 §8.2.1" },
  { header: "accept", breach: "left-off", status: 415, rfc: "RFC 3261 §8.2.3" },
  { header: "retry-after", breach: "left-off", status: 500, method: "INVITE", rfc: "RFC 3261 §14.2" },
  { header: "www-authenticate", breach: "left-off", status: 401, rfc: "RFC 3261 §21.4.2" },
  { header: "proxy-authenticate", breach: "left-off", status: 407, rfc: "RFC 3261 §21.4.8" },
  { header: "unsupported", breach: "left-off", status: 420, rfc: "RFC 3261 §8.2.2.3" },
  { header: "require", breach: "left-off", status: 421, rfc: "RFC 3261 §21.4.16" },
  { header: "min-se", breach: "left-off", status: 422, rfc: "RFC 4028 §6" },
  ...NOT_ON_ACK_OR_CANCEL.flatMap((header): ReadonlyArray<ProtectedMessage> => [
    { header, breach: "stated", request: "ACK", rfc: "RFC 3261 §20 Table 2" },
    { header, breach: "stated", request: "CANCEL", rfc: "RFC 3261 §20 Table 2" }
  ]),
  { header: "supported", breach: "stated", request: "ACK", rfc: "RFC 3261 §20 Table 3" },
  { header: "accept", breach: "stated", status: "2xx", method: "BYE", rfc: "RFC 3261 §20 Table 2" }
]
