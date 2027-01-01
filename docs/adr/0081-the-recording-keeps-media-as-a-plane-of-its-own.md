# The recording keeps media as a plane of its own

A recorded run keeps RTP and RTCP apart from SIP. A scene binds its media endpoints through the
recording's media view, and the binds alone decide the plane: a datagram between two media binds is media,
whatever its bytes. A datagram with a SIP bind, or an address nobody bound, at either end is SIP.
Both planes share one sequence and one clock, so a trace orders them together. Media never enters the SIP
ladder's message rows, the RFC audit or the loss watch.

- **One record per datagram**: its ends, its instants, its fate and its header fields. It holds no
  payload, only the length and a hash, and takes no heap memory.
- **The hash is fixed: 64-bit FNV-1a** of the payload without its padding. A packet that an element
  forwards unchanged has the same hash on both hops, in any run and in a capture. The rules that compare
  the two sides of an element depend on it.
- **A call's last packets are no fault.** A datagram sent to a media bind within a short grace after its
  release settles as released. Any other datagram that cannot be delivered fails the audit.
- **A run with no media pays nothing.** No SIP datagram is read for its plane.

Recorded as SIP events, ten seconds of one relayed call are 4,000 datagrams. Each is parsed as SIP, copied
and drawn as a row, and the ladder cannot be read.

## Rejected

- **Deciding the plane by reading the bytes.** A SIP message with a changed first octet, which a robustness
  test sends on purpose, would leave the SIP audit.
- **Keeping the payload.** The rules compare payloads and never read one.
- **Records as a type of the harness.** The same rules screen captures, which no harness recorded.
