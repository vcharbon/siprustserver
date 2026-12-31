# Egress never suspends an ingress loop: UDP sends are non-blocking, drop-and-count

**Status:** accepted

The kernel's handling of a UDP datagram, the effect on the loops, and the long form of §4,
§5 and the alternatives are in the [appendix](appendix/0033-egress-never-suspends-ingress.md).

## Context

Every ingress loop in this stack sends inline: the proxy's recv-shard core
(`ProxyCore::run`), the `sip-net` receive pump, the transaction owner and the b2bua router.
An awaited `UdpSocket::send_to` completes only when the send buffer has room. The kernel keeps
datagrams charged to the socket while they wait on an unresolved neighbour (3 × 1 s ARP cycles
by default, up to `unres_qlen_bytes`, which equals the default `SO_SNDBUF`) or on a stalled TX
ring. One dead peer therefore parks the loop for seconds, and every peer it serves sees loss
while every liveness signal reads healthy.
Detail: [appendix, context](appendix/0033-egress-never-suspends-ingress.md#context).

## Decision

1. **`UdpEndpoint::send_to` never suspends on the transport.** The real endpoint makes one
   non-blocking `sendto` on the fd. A full send buffer (`EAGAIN`) is
   `SendErrorKind::WouldBlock`, counted on the endpoint as `send_would_block`, and exported
   (`sip_proxy_udp_send_would_block_total` summed over shards and faces,
   `b2bua_udp_send_would_block_total`). The datagram is dropped, newest first; SIP
   retransmission covers the loss. The syscall is made directly, not through tokio's
   `try_send_to`, which reads "not writable" on a fresh socket until its first poll.
2. **`SO_SNDBUF` is a stated bind option** (`BindUdpOpts::send_buffer_bytes`, runner knobs
   `PROXY_UDP_SNDBUF` and `B2BUA_UDP_SNDBUF`). The SUT chart's kind values request 4 MiB. The
   kernel clamps at `net.core.wmem_max`, a host sysctl, so the host preflight requires it.
3. **The neighbour unresolved queue is bounded** to 16 KiB per neighbour in the proxy's network
   namespace (`net.ipv4.neigh.<if>.unres_qlen_bytes`, set by the proxy pod's init container).
   With 1 and 2, one dead L2 peer pins under 0.5 % of a socket; 256 dead peers at once would be
   needed to reach the buffer.
4. **A recv shard states its liveness.** Each proxy shard stamps the instant it dequeued a
   packet and clears it on return to waiting (`shared_loop::LoopPulse`). A shard on
   one packet past `PROXY_SHARD_STALL_MS` (2 000) fails `/readyz` and `/healthz` (ADR-0046 D4)
   and raises `sip_proxy_recv_shards_stalled`. The b2bua's transaction owner and router state
   theirs the same way (`b2bua::loops`): past `B2BUA_LOOP_STALL_MS`
   `/ready` and `/healthz` answer 503 and `b2bua_loop_stalled{loop}` rises (`/healthz` counts
   only the time the control thread ran, so a process frozen whole reads live at its thaw); past
   `B2BUA_LOOP_EXIT_MS`, read on two polls in a row, the process exits non-zero. No router turn
   waits on anything of one call: what one waits for is a round trip to the transaction owner or
   the timer driver, and a store read is an in-memory map behind a short lock. Neither threshold
   depends on a per-call bound; a CPU-starved worker's turns run long, so they stand at 10 s, for it to stay ready, and at
   15 s, for it to keep its calls.
   Detail: [appendix §4](appendix/0033-egress-never-suspends-ingress.md#4-a-recv-shard-states-its-liveness).
5. **The invariant, stated:** an ingress loop awaits nothing whose completion a third party
   controls. `RoutingStrategy` is synchronous: a strategy that needs a network answer resolves
   it off-loop and reads a cache. A replicated flush that needs a call's lock is queued as a
   turn of that call (`router/flush_turn.rs`).
   Detail: [appendix §5](appendix/0033-egress-never-suspends-ingress.md#5-the-invariant-stated).
6. **Each IO sink blocks only its own thread.** In the worker:

   | Thread | Hosts | May block |
   |---|---|---|
   | control | `/ready`, `/readyz`, `/healthz` (the router's tick), the limiter release sender | nothing |
   | repl | the changelog server: accept, serve, each peer's back-channel | nothing |
   | cdr | the drainer and its sink: file writes, or the broker's session tasks | only itself |

   Each is a current-thread runtime (`b2bua-runner-kit::threads`). `/metrics` is rendered on
   the main runtime; the OPTIONS answer stays on the router's keepalive lane (ADR-0050 §12), so
   the probe witnesses the data path. The poll watchdog watches main, control and repl, never
   cdr (ADR-0057 §6). The main runtime's threads are shared: the loops of the worker and every
   call's turn run on them. A turn that holds one thread stops none of the loops: one out of its
   cooperative budget, or that yields, is taken up by any free thread (`shared-loop`), and the
   control thread wakes a free one every 10 ms to drive the sockets and timers, which tokio leaves
   to the thread that ran last on them. All stop once every thread is held. The runtime has two
   threads at least, and `TOKIO_WORKER_THREADS` stated below that refuses boot. The proxy serves on
   the same runtime (`poll_watchdog::runtime`), its shards' loops held to the same. A CDR is handed off by `try_reserve`, a full queue counted as a drop; the
   sink's close waits at most `B2BUA_DRAIN_CDR_FLUSH_MS`; a broker's `connection.blocked` drops
   each record at once, counted `blocked`.

## Considered and rejected

- A per-socket egress task with a bounded queue: it only delays the same drops by its depth.
- `connect()` plus `IP_RECVERR`: the ARP cycle releases the queue, and the signalling sockets
  stay unconnected.
- A timeout around the send: a timer per send, and the loop still parks for the timeout.
- Only the sysctls: no sysctl bounds a NIC.

Detail: [appendix, alternatives](appendix/0033-egress-never-suspends-ingress.md#alternatives-considered).

## Consequences

- A pinned send buffer costs egress for the pinned window (counted drops), never ingress; with
  2 and 3 the window does not occur for a single dead neighbour.
- The proxy's per-peer `send_failure` includes `WouldBlock`; the transaction owner's
  `send_errors` leaves it out. A rising `*_send_would_block_total` means the kernel holds this socket's
  datagrams somewhere.
- `sip-net`'s slow lane reproduces the neighbour case in a network namespace: 62 of 64 sends
  refused in under 100 µs.
- A stalled proxy fails `/readyz` and `/healthz`: its node withdraws the VIPs (ADR-0056) and
  the livenessProbe restarts the proxy (ADR-0046 D4).
- The changelog server and the CDR broker write on threads of their own (6): a stalled peer
  costs that thread, never a loop. The pullers keep untimed writes on their own tasks.
