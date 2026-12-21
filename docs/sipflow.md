# sipflow: calls out of a capture, and the RFC rules on them

`sipflow` (`crates/sip-pcap`) reads pcap / pcapng, plain or gzipped, parses
every UDP datagram with the real SIP parser, correlates B2BUA legs into calls,
and prints ladders. It is an offline tool: never in a runner. `sipflow --help`
lists every flag; this page states the model behind them.

```sh
cargo build --release -p sip-pcap --bin sipflow
SF=target/release/sipflow

$SF capture.pcap --list                       # one line per call
$SF capture.pcap --call-id 7f3a --full        # ladders with raw messages
$SF /var/capture-ring/ --final-status none    # a directory of ring files
$SF capture.pcap --json > capture.flows.json  # the whole model (`sip_pcap::doc::FlowsDoc`)
$SF ring0.pcap ring1.pcap --contiguous 60000 --json   # one capture in two files
```

Several inputs read as one datagram stream in the given order (a directory's
ring files oldest first by mtime), so a fragment can straddle a file boundary.
`--contiguous <max-gap-ms>` states that the inputs are one capture and refuses
them (exit 2, both files named) when one overlaps the one before it, starts
more than the gap after it, or was given out of time order. Without it nothing
is checked: a directory of unrelated captures is a valid corpus.

`--reading <file>` sets the exemptions and parser bounds every parse of the run
uses (`sip_message::ToolReading`); without it, the RFC and the default bounds.

## Review mode: the RFC rules on the selected calls

`--rfc` reviews the calls the selection chose in the same run, under every rule
`rfc-rules` runs, the deactivated ones left out (`--list-rules` prints their tokens). Every hit prints under
its ladder (or as `rfc #n …` lines with `--list`); the per-rule summary, the
rules that had an occasion, goes to stderr. The review runs over every
selected group whatever `--limit` prints.

```sh
# the calls to one number, reviewed, the platform stated
$SF capture.pcap --ruri 15550100 --sut 192.0.2.9 --rfc

# the SUT read off the capture, the outputs kept
$SF capture.pcap --sut auto --rfc \
    --rfc-json review.json --rfc-doc review.flows.json > review.txt
```

`--sut` names the system under test's addresses (exact IPs, any port) and
stamps `side=platform|peer` on every hit, beside the topology `role=`.
`--sut auto` takes the addresses that re-originated a call under a derived
Call-ID (`1-<base>`), and refuses when no call carries that evidence.

A hit line: `rule emitter=<ip:port> role=<topology> side=<stated> taker=… cseq=…
leg=<Call-ID> @ <anchoring message> <evidence as flat JSON>`.

## Correlation

Correlation ties B2BUA legs into calls by a pipeline of strategies, in order:
a relayed header's whole value, one `;`-param of a header
(`P-Charging-Vector:icid-value` by default), the derived Call-ID loopback
`1-<original>`, then identity adjacency. Each has a flag that drops it; a
query's own `correlate` block replaces the pipeline.

Capture-stack duplicates (same bytes within 200 ms) are collapsed at ingest and
counted as `capture-dups`; a transaction's own retransmissions are marked and
skipped by the rules.

## Probe clock alignment

A merged capture whose probes' clocks disagree by more than the duplicate
window is aligned first. The offset between two probes is measured on the
datagrams both wrote, the k-th copy on one against the k-th on the other, and
stands on three agreeing deltas at least. A wider duplicate window is no
substitute: a clock offset lands anywhere in the T1 ladder's range, and a window
that wide merges real retransmissions too. The algorithm and why it holds are
in `crates/sip-pcap/src/align.rs`.

A clock that steps mid-capture is measured stretch by stretch. The later clock
is rebased, its probe-only messages with it, and the copies collapse as
capture-stack duplicates. Each stretch is one
`# aligned-probe=… reference=… from-us=… offset-ms=… pairs=…` line and a
`flow_stats.aligned_probes` entry of the document, a zero stretch included.

## Media

The capture's own descriptions say which datagrams are media: RTP and RTCP to
or from an address an SDP body states. Each RTP stream is attached to the leg
whose description stated it. `--json` writes a call's media in its group's
`media`: per stream its addresses, SSRC, counts, payload types, intervals,
timestamp step, numbering, markers, telephone events, gaps, RTCP, and the
media rules' verdict (`fit`, `fit_with_notes` or `unfit`, with the count of each
kind of finding). A call's `signalled` says how much of its negotiation the
capture shows: `none`, `read`, or `start_unseen` when a hop negotiated without
its initial INVITE in the capture; such a hop's streams carry `start_unseen`,
their packets before the first exchange the capture shows answered there are not
judged against the signalling, and they have no `after_answer_us`. Instants are
microseconds after the group's `t0_us`. The
payload is never in the document, nor its hash. The decisions are in
[ADR-0077](adr/0077-a-captures-media-plane-is-decided-by-its-signalling.md).

The site's capture ladder draws each stream among the messages, on their time: a row per
event (start, a later payload type, an RFC 4733 event, a gap, stop) from the sender's SIP
socket to the receiver's (the hop's dialog ends, read off the description's author), and one
bar beside the sender's lane in the colour of its fitness. A stream whose hop shows no initial
INVITE stands in a `no lane` column. Under the ladder, each call lists its streams: the
fitness chip, who sends to whom, payload types, packets, the start against the answer, the
packets lost, gaps and events, and each kind of finding on one line with its count. A
picked stream opens every figure. A call with no `media` reads `none`.

### A replay's media beside the capture's

A case's `source` view lists the replays of the case in each stored campaign's latest 60 full
and 60 partial runs of the environment the campaign's page reads
(`/api/campaign-replays?case=<case key>`, a cell found by its bundle directory's name) and
opens on the latest whose bundle holds a `media.json`; the `replay` picker names each by
lane, run and status, and one holding no media `no media`, or why (`bundle not on disk`, a
file that does not read). The replay's streams are a second set on the ladder, on the lanes
of the captured stream each was cut from (the pivot stream's `observed`), in long dashes of
their own colour with a hollow bar outlined in their band's colour: `replay start`,
`first heard` (the earliest arrival of a counted packet) and `replay stop` at the stream's due
instant (its start step's captured instant plus the step's offset) plus the instants
`media.json` states, `never played` at its due instant. A report that states no instant draws
no row. Under each captured stream's row, the replay's outcome for the stream cut from it:
played, never played, or not played and why (the payload type not negotiated, its leg's media
ended before it was due, a reference stream of the system); opaque frames or decoded; sent,
counted and heard, and the listener (`heard by none`, or `no listener` where its call has
none); missed at the start in ms (the wait and the cut apart) and lost after it in ms, each
beside its band's chip (`normal`, `degraded`, `failing`), `unheard` beside it where the
listener heard none; packets withheld; the legs' RTCP; and what differs from the capture, as
figures (packets, the start, the loss), or `not in the replay`; a call the replay was not cut
from gains no row. Under the table, the replay's head (mode, audio, the thresholds the bands
are cut at, the bundle), then every stream no captured row shows, each with why: `not in the
capture` (an authored stream), cut from a call not on the page, from a stream the call does
not show, or from a stream another one is shown under; a stream `media.json` states and the
replayed document lacks, with a warning (and one warning where `pivot.json` states no media).
Then each leg's endpoint, the hops the system forwarded, the media rules' findings, and the
cell's media lines in full (`media`, `media-mode`, `media-stream`, `media-leg`, `media-rules`,
`relay`, `planes`). A run's page shows the replay whose cell is its own bundle, with no capture
beside it, and nothing where the store holds none. A case no replay of which holds media reads
as before: no picker, no replay.

## A document back into a capture

```sh
$SF --to-pcap capture.anon.flows.json --out capture.anon.pcap
```

Encodes an emitted (typically anonymized) flows document as a classic pcap
(Ethernet / IPv4+IPv6 / UDP with computed checksums, the document's own sockets
and timestamps), so it is a capture again for every reader. The review's
regression fixture, `crates/sip-pcap/tests/fixtures/rfc-review/`, is made that
way.

## One call of a document

```sh
$SF index capture.flows.json
$SF get capture.flows.json --call-id 7f3a... [--cseq 2 --method BYE] [--raw]
```

`index` writes `capture.flows.json.idx`: the byte span and Call-ID of every
leg, and the size and modification time of the document it describes. `get`
reads one leg through it, one line per message or the wire text with `--raw`,
without loading the document. `--cseq` and `--method` select one transaction.
A missing or stale index is replaced by one scan of the document, said on
stderr.

## Corpus census

`--rfc-census <flows.json…|dir…>` sweeps already-emitted documents under every
rule and prints the aggregate report as JSON on stdout, its summary on stderr.
It reads no capture and modifies no document. A directory is walked for
`*.flows.json` through symlinks, each document swept once.

`--reparse <flows.json…|dir…>` walks the same way and re-parses every message
under the reading: one JSON line per message the parser refuses and per failed
non-fatal header of an accepted one, the totals on stderr.
