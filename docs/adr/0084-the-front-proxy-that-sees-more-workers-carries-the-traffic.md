# The front proxy that sees more workers carries the traffic

**Status:** accepted. Amends ADR-0056 (§1, §8, §9, and its rejection of an active/passive
announcement).

## Context

With both front proxies announced at equal rank, the routers spread the flows over them. In a
network split where each proxy still reaches one worker, both stay fit and announced. A flow the
routers send to one proxy is then cut off from every call and every backend on the other side. On
the lab, over a 35 s split, 298 of the 350 new calls of one flow ended 480 and the other flow lost
none. The spread brings little: a single-flow peer uses one proxy anyway, so each is sized for all
the traffic.

## Decision

### 1. One proxy carries the traffic, chosen by the workers it sees

`proxy.announce.metallb.nodes` lists the proxy nodes in order. The proxy that sees more workers
carries the traffic, and the order only breaks a tie. The proxies share no state. Each gives its
node's advertisements a rank, the number of AS-path prepends, and the routers keep the shortest
path:

`rank = nodes × missing workers + place in the list`, at most 10, MetalLB's maximum

The list names at most 5 nodes, so one missing worker always counts. Between two proxies that both miss
more workers than the rank can hold (4 with two nodes, 1 with five) the place in the list decides.

| Two proxies, P1 first | P1 | P2 | Carries |
|---|---|---|---|
| All well | 0 | 1 | P1 |
| Split, one worker each | 2 | 3 | P1 |
| P1 cut from one worker | 2 | 1 | P2 |
| Three workers, split 1 / 2 | 4 | 3 | P2 |
| A worker dead for both | 2 | 3 | P1 |

A worker counts as seen while it serves dialogs (`Alive` or `Slow`), as `/readyz` counts it. The
missing ones are measured against `worker.replicas`, the same number for both proxies, and not
against the EndpointSlices, which two proxies can read at different instants.

### 2. The rank is a preference

`/readyz`, `/fitz` and the route guard decide alone whether a node is announced (ADR-0056 §3,
§10). A rank that cannot be written stays as it is and the proxy keeps serving.

### 3. The ranks change in a fixed order

The proxies read one worker's death or return up to a probe round apart. If P1 took its worse rank
first, all the traffic would move to P2 and back. So a node nearer the head of the list takes a worse
rank later and a better one sooner, by `rankHoldMs` (8 s) per place, and only when that same rank was
the one wanted all that time. A worker both proxies lose or find moves nothing.

The hold covers the probe round (1 s), the writer's period (0.5 s), the spread of a rank's way to the
routers (1 s measured), up to 3 s more for a change that joins one MetalLB is already batching, and a
slow write (2 s at most). That is with frr-k8s reloading FRR 500 ms after a change, as the lab sets it.
Its default of 3 s adds 2.5 s to the hold.

### 4. Each proxy writes its own rank

The runner patches `asPathPrepend` on its node's two `BGPAdvertisement` objects, one per face, and
writes it again every 10 s, and at the next tick after a write that failed. Its Role allows `patch` on the release's advertisements by name. The
chart leaves the field out of the objects it renders, so an upgrade neither resets it nor conflicts
with the proxy over it. Two proxies that never wrote have equal ranks, and the routers spread the
flows.

MetalLB 0.16.2 or later is needed, in frr-k8s mode. An older one drops the field, which the proxy
reads in the answer and counts as a failed write. An alert tells of writes that keep failing.

The chart renders this only with `proxy.announce.metallb.enabled`. Ranks an operator writes by hand do
not follow the workers.

## Measured on the lab

FRR 10.6.2 as the router, frr-k8s reloading after 500 ms, no load.

| Event | Time to the routers |
|---|---|
| A rank changed | 8.7 to 9.7 s, the BGP sessions untouched, one next hop at every instant |
| P1's process killed | 2.9 s to P2, back on P1 at 9.4 s |
| P1 drained | 4 s to P2 |
| P2's pod replaced | no move |
| P1 cut from one of three workers | 20.5 s to P2, back on P1 9.6 s after P1 sees the worker again |
| A worker frozen 25 s, or a worker rollout | no move |

The 9 s are MetalLB's batching (3 s), frr-k8s (1 s) and FRR's delay before it applies a changed
route map (5 s). Until a cut
proxy's traffic moves, it stays on a proxy that reads the worker dead and places its new calls
elsewhere. In the split of one worker each both ranks change and the traffic does not move.

## Rejected

- **The rank as a node label** the advertisements select on. It needs `patch` on every node of the
  cluster, and a node with an unexpected label would be announced by no advertisement.
- **The missing workers alone, without an order.** Equal ranks spread the flows in the split of one
  worker each.
- **A lease held by one proxy.** The choice would then depend on the API server.
- **FRR's route-map delay lowered through frr-k8s's raw configuration.** It gives 4.8 s in place of 9 s.
  frr-k8s does not support raw configuration, and a line it refuses blocks the node's
  announcements.

## Residuals

- P1 back after a fault takes the traffic at once, so its loss moves the flows twice.
- In a split the new calls have no backup, and calls ringing on the worker that is cut off are lost as at
  a worker's death.
- If the split runs through the routers too, each side can use its own proxy.
- A router that ignores the AS-path length, or spreads over unequal paths, uses both proxies.
- Workers scaled up outside the chart hide a lost one: the total is `worker.replicas`. Scaling through the
  chart restarts both proxies.
- P2 carries no traffic, so a fault only traffic shows on it appears when it takes over.
