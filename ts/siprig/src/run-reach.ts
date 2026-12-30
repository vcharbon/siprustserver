/**
 * What the rig wrote in a call to reach its lane, read from the run
 * configuration of the case's bundle (`run-config.json`): the headers it
 * stamps on what it sends (`injected_headers`, `call_headers`), and with one
 * that states an address, the Request-URI the system makes of that address
 * alone. Both tell of the lane, not of the call.
 */
import * as HeaderName from "@sip/contracts/header-name"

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

export * as RunReach from "./run-reach.ts"
