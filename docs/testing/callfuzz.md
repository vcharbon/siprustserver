# Fuzzed calls at a system you do not run

`callfuzz-loadgen` places calls drawn from a seed at any element that routes a call to the
generator's callee: a B2BUA, a proxy, a gateway. Each draw is legal SIP, and the calls are judged
on the wire and on their endings alone, so a failing call is the element's or the fuzzer's own
defect. Every flag is in `--help`; this page is the order of work.

## Run

The element under test is at `192.0.2.5:5060`, the generator's host at `192.0.2.1`. The caller
sends from port 6000 (`--base-port`) and the callee listens on the next one: route the calls to
`192.0.2.1:6001` first. `fz_cell` expects that one destination and no no-answer time on it: a
callee whose `PRACK` is withheld rings past 64·T1 (32 s), and an element that gives up sooner
fails the call.

```bash
cargo build --release -p callfuzz-load -p callfuzz

mkdir run
CALLFUZZ_DRAWS=run/draws.jsonl ./target/release/callfuzz-loadgen \
  --target 192.0.2.5:5060 --bind-ip 192.0.2.1 --correlate to-user \
  --scenario fz_cell=1 --fuzz-black-box \
  --cps 5 --duration 60 --background-record-every 1 \
  --out-dir run --message-records run/message-log.jsonl --message-records-whole
```

- `--fuzz-seed` picks the calls: two runs of one seed place the same ones.
- `--system-address 192.0.2.6:5060`, repeatable, for an element that calls the callee from another
  address than `--target`: a ladder reads `sut` there too. It changes nothing else.
- `--correlate header` instead of `to-user` for an element that rewrites the called number and
  relays the `X-Loadgen-Id` header.
- A new directory per run: its files are appended to.

### On a lane of the rig

A lane whose file states `[fuzz]` (ADR-0060 appendix, the lane file) runs the same calls as a job:
`called` is the address its system routes them to, `match` how a call is told from another there
(`to-user`, `header`, `call-id`), and `black_box = true` stands for a system you do not run. The table
also leaves out the calls its system cannot pass: `cells = "end!=keepalive-unanswered"` where it pings
no dialog within a run, `rates = ["refer=0"]` where it takes no transfer. The words are those of
`--fuzz-cells` and `--fuzz-rate`, and a run with `--cells 'end=keepalive-unanswered'` draws such a call
all the same. The job binds the caller on the port before `called` and the transfer target on the port
after, all on one IP address. Where the lane's system calls its called parties from another address
than it is called at, the job states it (`--system-address`), unless the lane names it by a host
name; a connection the system opens from another port still reads as the party's leg in the ladder.
A system that tells its peers by the source address of a request takes that caller for the called
party: `caller` and `transfer` state an address of their own for each.
Without `called`, both parties are at the ends of the lane, and each speaks what its end does, TCP and
TLS included; a connection loses no message, so `lost-message` does nothing there, and the job says so. The job's
directory is a run as below; its `endpoints.json` holds the addresses, which a call placed again reads.

```bash
siprig-fuzz --lane reference --calls 100 --cps 5 --seed 1
```

`audio = true` in the table has the parties talk and what each heard judged, for a system that carries
media. The run's own word wins over it, `--audio` or `--no-audio`, `audio` in a session; where neither
says, the audio is not checked, and the job's result says so. A call placed again does as its run did.

In an agent's session (ADR-0092), `fuzz({ lane })` starts the job, and each of its `failures()`
reads, places again and reduces its call. The binaries are those of `CALLFUZZ_BIN_DIR`, else the
checkout's release build.

### On a simulated lane

A lane on the simulated clock names in `[fuzz]` the program that places its calls, `generator`, a command
on the `PATH` or an absolute path, beside `cells`, `rates`, `audio` and `black_box`. The program hosts the system in
its own process, on a paused clock, and binds no address. The job, the judge, `replay` and `minimise` are the
same as on any lane, for a program that keeps to this contract:

- It takes `--lane <id>` and, as `callfuzz-loadgen` does, `--scenario fz_cell=1`, `--fuzz-seed`,
  `--fuzz-call-seed`, `--fuzz-cells`, `--fuzz-rate`, `--fuzz-only`, `--fuzz-stretch`, `--fuzz-black-box`,
  `--fuzz-audio`, `--fuzz-audio-by`, `--fuzz-srtp`, `--cps`, `--duration`, `--out-dir`, `--message-records`,
  `--message-records-whole`, `--background-record-every` and `--metrics-addr`, which it may ignore.
  `--cps` times `--duration`, rounded, is the number of calls; the rate paces nothing.
- `--list-shapes`, beside `--lane` and the words of the draw, places nothing: exit 0, or a line
  `error: <why>` and another exit where they leave no call.
- It writes under `--out-dir` `call-outcomes.jsonl`, a line as each call ends, `audio.jsonl` where
  asked, though no call talks, and `load-result.json`, whose `meta` holds `target`, `cps` and `commandLine`, its
  own path first, and may hold `systemAddresses`, a list of the system's addresses beside `target`, each
  `host:port`. The draws go to the file `CALLFUZZ_DRAWS` names, the messages to `--message-records`. It makes
  `--out-dir` and the directory of the draws where they are not there.
- It exits 0 once every call is over, whatever they came to, else with another code. SIGTERM ends it.

## What `--fuzz-black-box` leaves out

What a compliant element may fail. A `--fuzz-rate` holds over it, and so does a `=` term of
`--fuzz-cells` on its dimension; a `!=` term leaves out more.

| Left out | Why | Put it back when |
|---|---|---|
| `end=keepalive-unanswered` | a callee silent in the talk phase ends the call only where the element pings its dialogs, which no RFC asks for | it pings: the first term below |
| `end=prack-unanswered` | when an unanswered PRACK ends the call, and how, is the element's choice | it ends the call: the second term below |
| `copy` | the copies are timed off transaction holds, which a compliant element may free at another instant | its transaction holds are the RFC's own: `--fuzz-rate copy=5` (0 in any run unless stated) |
| `nat` | a Via names a port nobody listens on, with `rport`: RFC 3261 §18.2.2 alone answers at that port, RFC 3581 at the right one | it implements RFC 3581: `--fuzz-rate nat=20` |
| `origin-break` | a party breaks its own `o=` line (RFC 3264 §8), and an element that relays descriptions passes the breach on | it writes its own `o=` line: `--fuzz-rate origin-break=5` |
| the probes | an `OPTIONS` in the dialog asks which party took it: an element may answer in the peer's place | it relays them: the third line below, in place of `--fuzz-black-box` |

```bash
--fuzz-cells 'end=caller-bye|callee-bye|cancel-before-1xx|cancel-crossing-1xx|cancel-after-1xx|cancel-then-early-bye|cancel-crossing-final|cancel-after-final|ack-withheld|bye-before-ack|prack-withheld|bye-crossing-ack|keepalive-unanswered'
--fuzz-cells 'end=caller-bye|callee-bye|cancel-before-1xx|cancel-crossing-1xx|cancel-after-1xx|cancel-then-early-bye|cancel-crossing-final|cancel-after-final|ack-withheld|bye-before-ack|prack-withheld|bye-crossing-ack|prack-unanswered'
--fuzz-cells 'end!=keepalive-unanswered|prack-unanswered' --fuzz-rate nat=0 --fuzz-rate origin-break=0
```

A caller in code starts from the same draw, `callfuzz::FuzzConfig::black_box()`.

## Lose, repeat and delay messages

Off unless stated, added to the command above. The parties send again what is lost, so a call
fails only where the element does not recover.

```bash
--fuzz-rate lost-message=100                                             # one named message a call
--drop-rate 0.03 --late-rate 0.03 --dup-rate 0.02 --echo-rate 0.05       # any datagram, by chance
```

- `lost-message`: the first copy of one message is lost, on the caller's leg or a callee's:
  `invite`, `100`, `reliable-18x`, `prack`, `prack-200`, `2xx`, `ack-2xx`, `non-2xx`, `ack-non-2xx`,
  `cancel`, `bye` or `re-invite`. The draw says which, `lost-message:2xx@caller`; `:unsent` follows
  where nothing in the call sends it, and nothing is then lost. A call may lose nothing without
  saying so, a 2xx a CANCEL beat for one, or a message whose exchange the rates below already
  faulted twice: `[DROPPED]` in the ladder is what was lost. Few calls send a `cancel` or a
  `non-2xx`: 1,500 calls lose each message on each leg, 200 do not.
- The rates lose, hold back, repeat or echo any datagram. An exchange meets two at most
  (`--exchange-faults-max`), so a retransmission always gets through.
- The faults come from the call's seed: a replay loses the same messages.
- Never drawn by name: a retransmission lost, an unreliable 18x, a message of a transfer's third
  party. Under any loss `reattempt` is not drawn: it needs a network that keeps every copy.

## A second destination

For an element that tries a second destination when the first one fails. Route the calls to
`192.0.2.1:6001`, then to `192.0.2.1:6002`, whatever user the Request-URI names, with a no-answer
time on the first route (20 s or so), and draw `fz_failover` in place of `fz_cell`:

```bash
--scenario fz_failover=1 --fuzz-failover-on 408,480,500,502,503,504
```

`--fuzz-failover-on` lists the refusals the element fails over on (these by default); it relays
any other. A first destination that rings too long or answers nothing always fails over. Every
other flag keeps its meaning, the loss flags above too. A node of the reference worker does it with
`B2BUA_DEST2`.

| Word | Values |
|---|---|
| `1st=` | how the first destination fails: `failover-<status>`, `kept-<status>` (relayed), `no-answer`, `dead` (not even a `100`) |
| `before=` | what it sent first: `nothing`, `ringing`, `two-forks`, `early-media` (an unreliable `183` with a description), `reliable` (a PRACKed one) |
| `cross=` | what crosses the switch: the caller's `cancel-` or `update-`, `ahead` of it or `behind`; the first destination's `late-ringing` or `late-answer`, crossing the element's CANCEL |
| `2nd=` | `answers`, `answers-reliably`, `answers-unrung` (no provisional), `refuses-<status>`, `silent` |
| `then=`, `by=` | what a party asks of the answered call, and who |

The `switched` check reads the parties' datagrams of each call that moved:

- `branch_reused`: both INVITEs under one Via branch (RFC 3261 §8.1.1.7). The Call-ID, the From tag
  and the CSeq may stay, as on a proxy's forks (§16.6).
- `answer_unreleased`, `not_cancelled`: the first destination's late 2xx without its ACK and BYE
  (§13.2.2.4), or its ringing without a CANCEL (§9.1).
- `tried_after_cancel`: the second INVITE after the 200 to the caller's CANCEL (§9.2).
- `answered_twice`: the second destination's description under the To tag of an unreliable `183`
  that held the first one's. The caller keeps the first answer she read (§13.2.1), so she talks to
  the destination that failed. A To tag of its own for the second makes it legal, after a reliable
  `183` too (§12.1.2), as does an UPDATE that moves her there (RFC 3311 §5.1): the RFC audit judges
  that one.
- `stale_media`: the first destination's address in what the caller is told after the switch, but the
  answer to her own early UPDATE, which a destination still ringing gives.
- `left_on_first`: a confirmed caller whose last description still names the first destination's
  address.

Not drawn: a first destination that sends a `100` and nothing more (a proxy waits 3 minutes on it,
§16.6), a redirection or a challenge, a third destination, `reattempt`. Each destination rings a
few seconds at most, its trains and PRACK holds shorter than `fz_cell`'s: two set-ups fit one wait.

## Read

```bash
./target/release/callfuzz-out judge run         # the verdict, and run/TRIAGE.md
```

Start with `TRIAGE.md`: a row per failure mode, one call's ladder for each, the words of the draw
that tell its calls from the passing ones, and the command that places the call again.

A ladder reads `sut` at the `target` of the run and at each of its `systemAddresses`, in
`load-result.json`. Any other address reads as a leg, so a system that calls from an address the run does not
state reads `bob -> bob`. On a lane whose target is a chain of several elements, `sut` is the whole chain: its
first element at the caller's side, its last at the called parties'.

One failure may not be the element's, `prack-after-invite-failure`: when a reliable provisional
and the failure arrive together, an element whose transaction layer ACKs first may still send its
PRACK.

## Reduce

Both verbs place calls: the element is still running, the generator's run has ended. They start the
program that the run's own command names, or the `callfuzz-loadgen` beside `callfuzz-out` where the run's
is gone. A program that hosts the element, on a simulated lane, needs nothing running.

```bash
./target/release/callfuzz-out replay run <seed> --times 5
./target/release/callfuzz-out minimise run <seed>
```

- `replay` says how many of the 5 calls failed, and how. Fewer than 5: the failure needs a race
  or a state the call alone does not make.
- `minimise` names what the failure needs. It holds the failure the call showed first, or the one
  `--sig <signature>` names among those the call showed, and takes away in halves the run's fault rates, the pieces
  of the draw and the words of the shape (who hangs up, what is sent early), three calls a step.

```
  1. 3 of 3 as drawn: jitter head:fold decor(bob):cseq-tab then=hold 1xx=reliable
  2. 3 of 3 with only decor(bob):cseq-tab 1xx=reliable
  3. 1xx=reliable kept: 0 of 3 without it, 3 of 3 with
  4. decor(bob):cseq-tab kept: 0 of 3 without it, 3 of 3 with
  5. 3 of 3 once more, what is left
  6. 0 of 3 with a plain call held 1.6 s
  7. 0 of 3 with a plain call of 22 messages
needs: decor(bob):cseq-tab, 1xx=reliable
tried in their place: a plain call held 1.6 s failed so in 0 of 3; a plain call of 22 messages failed so in 0 of 3
```

- `needs:` is what the failure needs: here a tab in the CSeq of what bob sends, on a call whose ring
  is reliable. With shape words alone, the element fails a call written plainly.
- A word may only make the call longer or add messages, so `minimise` tries two plain calls in
  place of the words. One lasts 0.5 s longer than what is left did, up to its first BYE or CANCEL.
  The other has about as many messages, with ringings repeated before the answer and INFOs after
  it. The count is of the datagrams the element took or sent on both legs. Its teardown of the call
  counts, a message sent again does not.
- A plain call that fails as often takes the place of the words, where its own messages show why:
  `needs: nothing it drew: a plain call held 3.2 s fails so`, or `a plain call of 18 messages fails
  so`.
  - The length needs a call that lasted longer than the plainest one, which is held 1 s. It is a
    length that fails, not the shortest: try others with `replay --fuzz-stretch talk-ms=2000`.
    Where the call ends because the element gave up waiting, the length runs up to that end.
  - The count needs a call that took as many of the added ringings or INFOs as what is left sent
    itself, one at least, and failed at a later one.
- Otherwise the words stay, and the line under them says what each plain call showed. `a plain call
  fails so at the first INFO added to it` blames the INFO, not the count. `3 failed another way`
  leaves the length or the count open.
- `(no CANCEL was sent)` beside a word: no failing call sent the request it names.
- No plain call is tried for a shape other than `fz_cell`, and the line under `needs:` says so.
- `drop-rate=0.03` there, the flag's or the `drop=` of `--scenario`: the call fails only under
  that rate, and `[DROPPED]` in its ladder is what was lost.
- A piece goes while the failure shows at least half as often as in step 1. `behind another
  failure` counts calls that also showed one the call as drawn did not: not taken as the same cause.
- `kept: no call is legal without it` is a word the shape requires, not one seen to matter.
- A word kept is tried again once less is left beside it. Where step 1 fails only sometimes, state
  a higher `--times`.
- What is left is placed once more, then printed as the shortest `replay` and as the generator's
  own command, which writes a new directory, for a report to whoever runs the element.
- A step lasts as long as the failure's timer: seconds in all for a refusal, two to four minutes
  where the timer is 15 to 32 s, up to ten where `TRIAGE.md` tells no word of that failure. The two
  plain calls add two steps, one of them as long as the call itself.

What is left is stated by flags, of the generator and of `replay`: `--fuzz-only <word>`,
repeatable, keeps that piece of the draw as it was drawn (`jitter`, `contact(bob)`, `head:fold`,
`hdr:emoji`, `decor(bob):cseq-tab`, `lost-message:bye`; `none` keeps no dimension), and
`--fuzz-cells` pins the shape. A plain call is drawn out by `--fuzz-stretch
ring-ms=5000,talk-ms=3000,rings=4,infos=2`, any of the four words alone too. `replay` takes a fault rate away by `--fuzz-rate drop-rate=0`.
Three draws depend on others: the jitter differs once a `cancel`, `refer` or `move` is taken out,
the digits once a `source`, `leap`, `silence` or `marker` is, the instant of a `cancel` or a
`stray-late` once the call loses nothing any more. No flag takes away a callee held
(`held(bob):…`), its `--fuzz-train` train (`train(bob)[3] …`) or the words of `fz_failover`
(`1st=… by=…`): `needs:` lists them `(not reduced)`.

## Compare

```bash
./target/release/callfuzz-out compare run-a run-b                   # the same seed, before and after a fix
./target/release/callfuzz-out signatures run-b --baseline run-a     # only the failure modes run-a lacks
```
