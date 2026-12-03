# Media relays compared

What a relay may do differently behind the media port (`b2bua::anchor::AnchorPort`), between the
simulated relay (`media-relay` through `media-anchor`) and an rtpengine daemon (through
`media-relay-rtpengine`, daemon 26.3.1.5). The port's contract is what both meet. Where they differ,
the column "rely on" says what a controller and a test may count on. A difference is fixed in the
simulated relay only where it behaves worse than the daemon; a difference where the daemon is the
worse one, or only different, is listed here and handled by the adapter or the deployment. An entry
marked *unverified* is the simulated relay's provisional choice, not checked against a running
daemon. Terms: [media-relay.md](media-relay.md).

| behaviour | simulated relay | rtpengine | rely on |
| --- | --- | --- | --- |
| RTP toward a party whose stated direction receives nothing (`sendonly`, `inactive`, RFC 3264 §6.1) | withheld, counted in the sender's side as received and as withheld | withheld, counted in the sender's `stats`, not as an error | the port's contract: withheld, counted as received |
| RTCP toward such a party (RFC 3264 §5.1) | sent | *unverified* | nothing |
| what a party sends against its own direction | forwarded | `recvonly`: forwarded; `inactive`: *unverified* | nothing: neither relay drops it for its sender |
| a repeated `Open` of a held session | the same ports, the far addresses kept | the same ports, both sides set back to a placeholder: no media until they are stated again | the controller states both sides after every `Open` |
| a side not stated yet | hears no one, its datagrams dropped as not stated | a placeholder address: its datagrams dropped by strict source | no media from a side before it is stated |
| a session that forwards nothing for a time | one inactivity notice; the session stays and forwards | removed at the daemon's timeout (a ring, a silent `sendonly`/`recvonly` hold, media blocked by direction), at its silent timeout when both sides are `inactive`, and any session at its final timeout, each up to a second past its bound; its statistics lost | the controller releases every session; the daemon's timeouts stay above the longest ring and hold a deployment allows |
| a session no controller releases | held until the relay closes | held until the daemon's final timeout | a leak check reads the sessions held before it compares granted with released |
| a session the relay lets go on its own | only at a test's `expire`: freed as at a release, counted released, one "gone" notice with the session's name and the notice address last stated for it | at each of its timeouts, never at a controller's `delete` nor when the daemon stops; with its callback URL set, it calls back the address the session's last `offer` or `answer` stated, one `teardown` naming the session, after the session is gone; the adapter's listener delivers it once a `query` finds the session gone | a far address or a release of it answers not held; a far address so answered ends the call (a relay session gone), and so does the simulated relay's notice, delivered to the worker it names, and the rtpengine callback the adapter's listener confirms |
| a far address with no RTCP address (`rtcp: None`) | no RTCP sent to the party, none heard from it | RTCP sent to the port above the RTP port | the engine states none only for RTP on port 65535 |
| a far address on one of the relay's own IPs, or on port 0 | refused, nothing changed | *unverified* | the engine states neither |
| a datagram from a source not stated (strict source) | dropped, counted on its side by reason, not in the port's report | dropped, counted among the stream's errors, not in the port's report | the port's report counts only what a side received and sent |
| an RTP payload type no description lists | forwarded, uncounted | forwarded, counted among the stream's errors | forwarded |
| `List` | every name held | at most the adapter's limit of names; a reply that holds the limit, or a list too long for a datagram, answered unreachable | a whole list, or unreachable |
| the interface of a side | one address for every side | the interface named for each side; a name the adapter's settings do not map refused before the daemon is asked | the relay's choice when none is named |
| a session's key | a 64-bit hash of its name: two names share a session by odds of about `sessions / 2^64` | its name | the name |
| a command sent again | answered from the same state | the adapter sends a cookie again only for a retry of an equal command; the daemon replays any cookie it saw in the last 60 s | the port's answer |
| a flag of a message (`strict source`, `port latching`) | n/a | kept for the message that carries it only: the adapter states them on each | n/a |
| a release | at once | at once: the adapter sends `delete delay: 0` against the daemon's default of 30 s | at once |
| a learned side: which source it takes | the first source that sends to each port after a statement that changed its RTP address, its RTCP address or its source (a statement that keeps the three keeps every source the side took); a source at the stated address takes its place for 3 s from that first datagram (provisional), then the side holds it | the first source after each message that states the side (`endpoint-learning: heuristic`); for about 3 s from the message any source can take it and is forwarded, a source at the stated address, its IP or its port taking it at once; then strict source holds it | a party that alone sends to its side, from one source, is taken; nothing before a source is taken |
| a learned side stated again with the same description | keeps what it took | opens the window again: the next source to send can take it | the engine states a side only when what it states changes |
| a learned side stated again with only its direction changed (a hold, RFC 3264 §8.4, and its resume) | keeps the sources it took and opens no window: a held party that is silent still gets the other side's media at its source | opens the window again, as at any message; a held party that is silent keeps its source while no other source sends | the source taken stays while no other source sends to the side |
| a third source inside the window | refused, unless it sends from the stated address | forwarded, and it can take the side: the taken source can move between two sources that both send | nothing inside the window; past it, the source taken alone |
| the ranking of sources inside the window | the exact stated address of the component takes the place of the source taken, no other | the stated address and port first, then the stated address, then the stated port | a source at the exact stated address |
| a statement of the other side of a learned side | changes nothing of what the learned side took | opens the window again on the learned side: a third source sending then can be taken | each statement of either side of a call is a time at which a learned side can take another source |
| a stale source still sending when a statement changes the learned side's address | the first source after the statement is taken, the stale one too, and held for the rest of the call unless a source at the stated address sends inside the window | takes the party that goes on sending once the stale source stops inside the window | a stale source that sends first after a statement can be taken |
| a learned side's RTCP | learned apart from RTP, from RTCP datagrams | learned apart, from RTCP packets | RTCP to the stated address until the party sends some |
| a learned side whose direction blocks its packets | learned from them | learned from them | learned |
| the key of a side (`endpoint-learning`) | n/a | kept from the message that states the side until the next one: the adapter states it on each | n/a |
