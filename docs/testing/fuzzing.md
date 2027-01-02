# Coverage-guided fuzzing

The no-panic property lanes (ADR-0051 §8) mutate fixed seeds by the protocol's structure and
never learn which inputs reach new code. Coverage-guided fuzzing does: libFuzzer keeps every
input that reaches a new edge and mutates from it. It runs in its own workspace (`fuzz/`, a
pinned nightly), as **discovery only**: it is never a gate, `just lint` and `just test` never build it,
and a finding counts once it is a committed regression test in the owning crate.

## When to run it

After a change to a crate a target covers, before the branch merges, when the change touches
how that crate reads peer input: a parser, a decoder, a header read, the SDP answer, the
turn's rule chain, the proxy's datagram path. A run of 10 to 60 minutes on the targets of
the touched crates is the normal size; a campaign (hours per target, several processes) is
for a new target or a rewrite of a reader. Never as a CI gate: a run's outcome depends on
time and luck.

## Targets

Ordered by what a panic costs (ADR-0051 §5): `just fuzz-list` prints them in this order.

| Target | Drives | A panic there |
|---|---|---|
| `initial_invite` | the caller's INVITE folded through a decision's route as the shell's initial turn folds it (plain, stated headers, parts attached beside the caller's body, body replaced, a refused destination); the call is refused or its b-leg INVITE reads back and refreezes to itself, then a turn-lane script runs over the call twice and the runs agree | tears the call down as it is born; every caller reaches it before any dialog exists |
| `b2bua_turn` | a turn-lane script over the call dialled under its setup (plain, a session timer of the parties' or of the stack's, early media masked under each strategy, a transfer that goes through), one step's SIP text replaced by the input; two runs agree | tears the call down |
| `unheld_response` | a final for a call this node does not hold, its via-extension signed with the cluster key: the ACK, BYE and rejecting answer built from its Contact, Record-Route and SDP; a verified final is answered as it is owed | panics in the per-call queue the response is dispatched to |
| `sdp_answer` | every SDP read, answer and restatement of the message lane's probe, over two descriptions; each edit of a description's payload formats reads back as what was asked of it, its other streams as they were | tears the call down (the answer is built in a turn) |
| `worker_probe` | the health probe reading a worker's OPTIONS answer whose status and header lines (`X-Overload`, `X-Readiness`, `X-Incarnation`) are the input, then a caller's INVITE routed on what it read | exits the proxy process: its runner ends when the probe does |
| `overload_value` | lines read as `X-Overload` and `X-Readiness` values, each payload fed to the load observer a probe interval apart; a payload that reads is in range | exits the proxy process: its runner ends when the probe does |
| `proxy_datagram` | one proxy core on the simulated fabric, every name resolved in-process, the input sent twice from a seed's peer; every response the proxy sends outside the workers goes to its top Via's target (RFC 3261 §18.2.2) | restarts the recv loop every call shares |
| `proxy_variants` | `proxy_datagram` on the rig's variants: the self-gate closed, no worker alive, one worker down, two faces, names that resolve to nothing | restarts the recv loop every call shares |
| `rtpengine_reply` | a media relay's datagram read as the rtpengine media port reads a reply: the frame (a cookie, a space, one dictionary), the bencode decoder, and every typed reply of the body (the outcome, the relay port its description states, the names of a `list`, the statistics of a `query` or a `delete`); a frame read states its cookie, a granted port is not 0 | ends the port's reply reader, which nothing restarts: every opening after it stays pending, every command is unreachable |
| `srtp_unprotect` | the packets of one SRTP session under one suite, over new keys and its key stated again with another MKI or lifetime: each is refused as it is and left as it was, no key having made it; what the sender protects of it, the receiver gives back once, its replay refused; a key the session ran under is no new key, and both ends count the same packets left | ends the task that forwards the stream: its media stops |
| `repl_frame` | the replication stream reader and frame decoder; a decoded frame writes back to itself | restarts the replication task |
| `call_snapshot` | the call body decode; a decoded call writes back to itself | restarts the replication task |
| `rtpengine_callback` | a media relay's callback body read as the rtpengine port's listener reads it: the fixed frame (a prefix, the session's name unescaped, a suffix) over any bytes; a session read is at most the longest name, and framed again it is the body | drops that request's connection with no answer: the session's notice is lost unless the relay sends it again |
| `relay_core` | the media relay's core: commands, datagrams and advances of the clock drawn from the input; after each, a port has one holder, a datagram is forwarded only between the two sides of a held session, and the counters add up | ends that relay session (ADR-0093 §4) |
| `codec_decode` | one audio codec's decoder and encoder, the calls of a stream drawn from the input (payloads, holes, noise, samples, rate requests): a payload decodes to the samples it states or is refused, a hole takes at most what the codec conceals, nothing is written past the count answered | no binary links the crate yet |
| `sdes_key` | the key parameters of a `crypto` attribute read for each suite: a key that reads is written as text that reads to the same text | tears the call down (the description is read in a turn) |
| `message_roundtrip` | every entry point of the message lane's probe, and parse → render → parse: the rendering reads back to itself and passes the write check | drops one datagram (contained) |
| `stream` | a connection's bytes through the stream splitter, whole and cut: the same messages and the same refusal, each within the bound and read by the parser at the length it was split at | closes one connection; a failure of the last check is two readers that frame one stream apart (message smuggling) |
| `must_accept` | a value of one header's grammar or of a start line (the conformance suite's generator), its derivation steered by the input, in a whole message: the production path and the typed reader read it, unless a stated rule refuses that form | drops one datagram; a failure is a false refusal |
| `no_progress` | the input through the message lane's probe and as a multipart body under the boundary its first line names, each of its lines as a header line of a request through the probe again, and each line through the text readers (list splits, escapes, reason keys, MSCML): no reader's step stalls | drops one datagram; a failure is a reader that would have spun |
| `multipart` | a multipart body under its boundary: one the reader accepts closes, every line starting with the delimiter up to the close follows a CRLF and is a delimiter line, one per part, each part between its own and the next one's CRLF; a boundary off form frames nothing, both readers read the same parts, and the parts composed again read back as themselves | drops one datagram |
| `credentials` | each line as each header of the authentication family; an accepted Authorization or Proxy-Authorization reads, and the rendering reads back to itself and passes the write check | drops one datagram |

A target compiles in the driver and seeds of its no-panic lane from the crate's own test tree
(`fuzz/lanes`), so it drives what the lane drives. A change to a lane driver's signature
breaks the fuzz build, which nothing else builds: check it in the same change with
`cd fuzz && cargo check --workspace --bins`.

## Running

Prerequisite: `cargo install cargo-fuzz`; the nightly of `fuzz/rust-toolchain.toml` installs on
first use.

```bash
just fuzz b2bua_turn --minutes 60 --jobs 8   # fuzz one target
just fuzz-min b2bua_turn                     # minimise its corpus
just fuzz-cov b2bua_turn                     # line coverage its corpus reaches, per file
```

`scripts/fuzz.sh` holds the details (its header lists every command and variable). A run
first rewrites the lanes' seeds under `fuzz/seeds-out`, grows its corpus under `fuzz/corpus`
(`FUZZ_CORPUS` moves it), and reads more seed corpora from `FUZZ_SEEDS`; seeds taken from
real traffic belong in such a directory, outside this repository.

What a run checks beside panics:

- **Superlinear time**: an input that runs past `-timeout` (10 s, `FUZZ_TIMEOUT`) is kept as
  a timeout; inputs grow to 64 KiB, so work quadratic in the input crosses it.
- **Allocations sized from input**: `-rss_limit_mb=1024` per process, and the targets' own cap on one
  allocation (`fuzz/lanes/src/alloc_cap.rs`), in place of `-malloc_limit_mb`, which needs a
  sanitizer's malloc hooks. The build is sanitizer-free: the workspace forbids `unsafe`
  code, and its audited exceptions are socket calls the simulated fabric never makes.
- **Arithmetic overflow and debug assertions**: on, as in the lanes.
- **Recursion driven by input**: each case runs on the lanes' small stack.
- **A reader that stalls**: a loop of `sip-message` over its input runs on the bounded cursor
  (ADR-0057 §5), whose step that moves no byte on is a recoverable error in a release build
  and a panic under `cfg(fuzzing)`, which cargo-fuzz sets: every target reports one, and
  `no_progress` aims at it.
- **Accepted means readable**: a message the strict parser accepted reads through the typed
  reader of every header ingress vouches for (`no_panic_lane/readable.rs`), and so does one a
  parser stating every generic exemption accepted. The lane, its structured corpus and
  `message_roundtrip` carry it from one site. A header with a row `readable/<header>` on the
  conformance ratchet is left out until the row leaves the list.
- **Broken means refused** (`no_panic_lane/break_rule.rs`): an accepted message with one
  operator breaking one rule (a single-valued header twice, a second `tag` or `branch`, junk
  after a value, a control byte, no blank line, a URI parameter repeated with another value)
  is refused by the parser that accepted it, the exempting one included; a From or Contact URI
  parameter repeated with an equal value is accepted where the set names it and refused where
  it does not.
- **Valid means accepted**: `must_accept` is the one target that fails on a false refusal.

With `--jobs J` the run forks J processes; a crash, timeout or OOM is kept under
`fuzz/artifacts/<target>/` and the run goes on. cargo-fuzz builds the target; the fuzzer runs
outside cargo, so a cargo wrapper's limits see only the build.

## A finding

1. Reproduce it: `scripts/fuzz.sh repro <target> fuzz/artifacts/<target>/<file>` shows its panic;
   `scripts/fuzz.sh tmin <target> <file>` shrinks it to `<file>.min`.
2. Write it as a unit test that fails on the input, in the owning crate's default lane: beside
   the code it exercises, or in the crate's lane regressions where it has them
   (`sip-message`'s `no_panic_lane/regressions.rs`). An input grown from real traffic
   (a `FUZZ_SEEDS` corpus) is restated with synthetic values first: names, numbers and
   addresses of the documentation ranges, so nothing of the traffic reaches the test.
3. Fix it in the same change. A finding that needs a design change gets its own ticket, with
   the input attached.

The instrumented builds take about 3 GB under `fuzz/target`; `just disk` lists it.
