/** A `host:port` socket address as a rig file states it. */
import * as Schema from "effect/Schema"

/** The highest port a socket address names. */
export const MAX_PORT = 65535

/** A `host:port` socket address, an IPv6 host bracketed, its port at most {@link MAX_PORT}. */
export const HostPort = Schema.String.check(
  Schema.isPattern(/^(\[[0-9a-fA-F.]*:[0-9a-fA-F:.]*\]|[^\s:[\]]+):\d{1,5}$/, { title: "host:port" }),
  Schema.makeFilter((address) => Number(/\d+$/.exec(address)?.[0] ?? 0) <= MAX_PORT || `a port of at most ${MAX_PORT}`)
)

/** The host of the socket address `address`, brackets off an IPv6 one. */
export const hostOf = (address: string): string => address.slice(0, address.lastIndexOf(":")).replace(/^\[(.*)\]$/, "$1")

/** The port of the socket address `address`. */
export const portOf = (address: string): number => Number(address.slice(address.lastIndexOf(":") + 1))
