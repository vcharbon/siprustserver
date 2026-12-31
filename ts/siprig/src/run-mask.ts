/**
 * What a call says without what is made for it or by its lane, so that two
 * calls compare: the doc comment of `compare` (`run-surface.ts`) lists what is
 * masked. A mask leaves a name in the place of a value, so a value that one
 * side alone has still shows.
 */
import * as HeaderName from "@sip/contracts/header-name"
import { isStamp, type Stamps } from "./run-reach.ts"
import type { Message } from "./run-surface.ts"

type Mask = (text: string) => string

/** An address of no party: a hold states one. */
const NOWHERE = /^(?:0\.0\.0\.0|\[?::\]?|.*\.invalid)$/i

const hostOf = (host: string): string => (NOWHERE.test(host) ? host : "<host>")

const URI_HOST = /(\bsips?:(?:[^@\s<>?",]*@)?)(\[[^\]]*\]|[\w.-]+)(?::\d+)?/gi
const ADDRESS = /(?<![\w.-]|\w\/)(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f.]*:[0-9a-f:.]*\])(?![\w-]|\.\d)(?::\d+)?/gi
const PORT = /(?<=\bport"?\s*[:=]\s*"?)\d+/gi
const TAG = /(?<=(?:^|[;?&\s]|%3B|%26)(?:(?:to|from|local|remote)-)?tag(?:=|%3D))(?:(?!%3B|%26)[^;,&?\s>"])+/gi
const DIGEST = /(?<=\b(?:c?nonce|opaque|response)=")[^"]*/gi

const replaced = (text: string, value: string, name: string): string => (value === "" ? text : text.split(value).join(name))

/** Masks a text of a call that has the Call-IDs `callIds`, each plain or escaped as in a URI. */
export const textMaskOf = (callIds: Iterable<string>): Mask => {
  const ids = [...new Set([...callIds].flatMap((id) => [id, encodeURIComponent(id)]))].sort((a, b) => b.length - a.length)
  return (text) =>
    ids.reduce((masked, id) => replaced(masked, id, "<call-id>"), text)
      .replace(TAG, "<tag>")
      .replace(DIGEST, "<digest>")
      .replace(URI_HOST, (_, before: string, host: string) => `${before}${hostOf(host)}`)
      .replace(ADDRESS, (_, host: string) => hostOf(host))
      .replace(PORT, "<port>")
}

/** The URI parameters that RFCs define: any other in a dialog's target is the system's own. */
const DEFINED = new Set(["transport", "user", "method", "ttl", "maddr", "lr", "ob", "comp", "cause", "target", "phone-context"])

/** A URI that a party gave as where to reach it. */
const targetMasked: Mask = (uri) => uri.replace(/;([^;=?>]+)=[^;?>]*/g, (all, name: string) => (DEFINED.has(name.toLowerCase()) ? all : `;${name}=<value>`))

const targetsMasked: Mask = (value) => value.replace(/<[^>]*>/g, targetMasked)

/** The headers that hold more than {@link textMaskOf} masks, or nothing else. */
const HEADERS: Readonly<Record<string, Mask>> = {
  via: (value) => value.trim().split(/\s/)[0] ?? "",
  "call-id": () => "<call-id>",
  "session-id": () => "<session-id>",
  cseq: (value) => value.replace(/^\d+/, "<number>"),
  rseq: () => "<number>",
  rack: (value) => value.replace(/^\d+\s+\d+/, "<number> <number>"),
  date: () => "<date>",
  timestamp: () => "<date>",
  "content-length": () => "<length>",
  identity: (value) => value.replace(/^[^;\s]+/, "<signature>"),
  contact: targetsMasked,
  route: targetsMasked,
  "record-route": targetsMasked
}

const SDP_LINES: ReadonlyArray<readonly [RegExp, (...parts: ReadonlyArray<string>) => string]> = [
  [/^(o=\S+) \S+ \S+ (IN IP\d) (\S+)/, (_, user, type, host) => `${user} <session> <version> ${type} ${hostOf(host!)}`],
  [/^(c=IN IP\d) ([^\s/]+)/, (_, type, host) => `${type} ${hostOf(host!)}`],
  [/^(m=\S+) (\d+)/, (_, media, port) => `${media} ${port === "0" ? port : "<port>"}`],
  [/^(a=rtcp:)\d+/, (_, name) => `${name}<port>`],
  [/^(a=candidate:)\S+ (\d+ \S+) \d+ \S+ \d+ (typ \S+).*/, (_, name, component, type) => `${name}<candidate> ${component} ${type}`],
  [/^(a=(?:ice-ufrag|ice-pwd|remote-candidates|tls-id):).*/, (_, name) => `${name}<value>`],
  [/^(a=fingerprint:\S+) .*/, (_, hash) => `${hash} <key>`],
  [/^(a=crypto:.*?\binline:)[^|\s]+/, (_, suite) => `${suite}<key>`],
  [/^(a=ssrc:)\d+( [^:]+).*/, (_, name, attribute) => `${name}<ssrc>${attribute}`]
]

const sdpMasked = (sdp: string, mask: Mask): string =>
  sdp.split(/\r?\n/).map((line) => mask(SDP_LINES.reduce((masked, [pattern, by]) => masked.replace(pattern, by), line))).join("\n")

/** The boundary of the parts of a multipart body. */
const boundaryOf = (message: Message): string => /;\s*boundary="?([^";]+)/i.exec(message.header("content-type") ?? "")?.[1]?.trim() ?? ""

const inDialog = (message: Message): boolean => /;\s*tag=/i.test(message.header("to") ?? "")

/**
 * The parts of `message` by name, masked: its Request-URI, compared as `uri`,
 * its reason phrase, each header, its session description, the rest of its
 * body. A header of `stamps` keeps its name alone, the rig making its value
 * for each call. Beside a call of another lane, whose rig stamps `other`, one
 * the rig sent is left out, and so is one relayed that `other` has not: the
 * system of that lane had none to relay.
 */
export const maskedOf = (message: Message, uri: string | undefined, mask: Mask, stamps: Stamps, other?: Stamps): ReadonlyMap<string, string> => {
  const boundary = boundaryOf(message)
  const own: Mask = (text) => mask(replaced(text, boundary, "<boundary>"))
  const headers = message.headerNames.flatMap((name): ReadonlyArray<readonly [string, string]> => {
    const stated = message.headers(name).map((value) => ({ value, stamped: isStamp(stamps, name, value) }))
    const canonical = HeaderName.canonical(name)
    const left = other !== undefined && (message.direction === "sent" || !other.has(canonical))
    const values = left ? stated.filter(({ stamped }) => !stamped) : stated
    if (values.length === 0) return []
    const special = HEADERS[canonical] ?? ((value) => value)
    return [[canonical, values.map(({ stamped, value }) => (stamped ? "<stamped>" : own(special(value)))).join(", ")]]
  })
  const { reason, sdp } = message
  const rest = sdp === undefined ? message.body : message.body.replace(sdp, () => "")
  return new Map([
    ...(uri === undefined ? [] : [["request-uri", mask(inDialog(message) ? targetMasked(uri) : uri)] as const]),
    ...(reason === undefined ? [] : [["reason phrase", reason] as const]),
    ...headers,
    ...(sdp === undefined ? [] : [["sdp", sdpMasked(sdp, mask)] as const]),
    ...(rest === "" ? [] : [["body", own(rest).replace(/\r\n/g, "\n")] as const])
  ])
}

export * as RunMask from "./run-mask.ts"
