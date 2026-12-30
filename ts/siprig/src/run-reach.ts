/**
 * What the rig wrote in a call to reach its lane, read from the run
 * configuration of the case's bundle (`run-config.json`): the headers it
 * stamps on what it sends (`injected_headers`, `call_headers`), and with one
 * that states an address, the Request-URI the system makes of that address
 * alone. Both tell of the lane, not of the call.
 */
import * as HeaderName from "@sip/contracts/header-name"
import type { Message } from "./run-surface.ts"

/** The headers a run stamped, by their canonical name, each with every value it stated. */
export type Stamps = ReadonlyMap<string, ReadonlyArray<string>>

const record = (value: unknown): Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null ? value as Readonly<Record<string, unknown>> : {}

/** The headers that `config`, a bundle's run configuration, states; none where it states none. */
export const stampsOf = (config: unknown): Stamps => {
  const { call_headers, injected_headers } = record(config)
  const stated = [record(injected_headers), ...Object.values(record(call_headers)).map(record)].flatMap(Object.entries)
  const stamps = new Map<string, Array<string>>()
  for (const [name, value] of stated) {
    if (typeof value !== "string") continue
    const canonical = HeaderName.canonical(name)
    stamps.set(canonical, [...stamps.get(canonical) ?? [], value])
  }
  return stamps
}

/** Whether the rig stamped the header `name` with `value`: the same name with another value is the case's own. */
export const isStamp = (stamps: Stamps, name: string, value: string): boolean =>
  stamps.get(HeaderName.canonical(name))?.includes(value) ?? false

const ADDRESS_ALONE = /^sips?:\[?([\w.:-]+?)\]?:(\d+)(?:[;?].*)?$/i

/** Whether `text` holds `word` whole, not as a part of a longer number or name. */
const states = (text: string, word: string): boolean =>
  text.split(word).some((before, at, parts) => at < parts.length - 1 && !/[\w.]$/.test(before) && !/^[\w.]/.test(parts[at + 1]!))

/** Whether `uri` names no user, only an address that a stamped header states. */
export const isStampedAddress = (stamps: Stamps, uri: string): boolean => {
  const [, host, port] = ADDRESS_ALONE.exec(uri) ?? []
  if (host === undefined || port === undefined) return false
  return [...stamps.values()].flat().some((value) => states(value, host) && states(value, port))
}

const USER = /^sips?:([^@\s<>?]*)@/i

const userOf = (uri: string | undefined): string | undefined => (uri === undefined ? undefined : USER.exec(uri)?.[1])

/** The users that the test's parties dial in `messages`: those of the Request-URI of each INVITE they send out of a dialog. */
export const dialledUsersOf = (messages: ReadonlyArray<Message>): ReadonlyArray<string> => [
  ...new Set(
    messages
      .filter(({ direction, method, status }) => direction === "sent" && method === "INVITE" && status === undefined)
      .filter((message) => !/;\s*tag=/i.test(message.header("to") ?? ""))
      .flatMap(({ uri }) => userOf(uri) ?? [])
  )
]

/** A message of a call, with what the rig wrote to reach its lane and the users the call dialled. */
interface Reaching {
  readonly message: Message
  readonly stamps: Stamps
  readonly dialled: ReadonlyArray<string>
}

const isReached = ({ message, stamps }: Reaching): boolean => message.uri !== undefined && isStampedAddress(stamps, message.uri)

/** The Request-URI of `one` with the dialled user in it, that of `other` where the call dialled it. */
const dialledUri = ({ dialled, message }: Reaching, other: string | undefined): string | undefined => {
  const user = dialled.find((name) => name === other) ?? dialled[0]
  return user === undefined ? message.uri : message.uri?.replace(/^sips?:/i, (scheme) => `${scheme}${user}@`)
}

/**
 * The Request-URIs of two messages of two lanes, as they compare: where one
 * side alone holds no user but the address its rig states, it stands for the
 * user its call dialled. A request within a dialog names the target its peer
 * gave, which has no user where that of the other side has none either.
 */
export const urisReached = (a: Reaching, b: Reaching): readonly [string | undefined, string | undefined] => {
  const [userA, userB] = [userOf(a.message.uri), userOf(b.message.uri)]
  if (isReached(a) === isReached(b)) return [a.message.uri, b.message.uri]
  const inDialog = /;\s*tag=/i.test(a.message.header("to") ?? "")
  if (inDialog && userA === undefined && userB === undefined) return [a.message.uri, b.message.uri]
  return isReached(a) ? [dialledUri(a, userB), b.message.uri] : [a.message.uri, dialledUri(b, userA)]
}

export * as RunReach from "./run-reach.ts"
