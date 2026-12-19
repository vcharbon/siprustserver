# RTP player vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "RTP player
vocabulary". `rtp-player-core` holds them: a pure crate that turns a script into G.711 RTP
packets with their deadlines, and reads what an endpoint hears. `rtp-player` runs it.

**Player**:
The RTP endpoint the tests, the rig, the load generator and replay share: a stream and a
listener on a UDP endpoint of `sip-net`, and, when it is bound as a pair, the RTCP endpoint
on the port above (RFC 3550 §11), from which its reports leave. Each play is a task that
sends its packets at their deadlines on `tokio::time` and ends with what it sent; the far
address can change while it runs. The endpoint and the clock are the caller's, so one
player serves the simulated fabric under the paused clock and real UDP. A stop ends an
event in progress with its three finals, then sends the last report and a BYE; a player
dropped without a stop sends nothing more, as an endpoint that vanished.
_Avoid_: "talker".

**Script**:
The verbs one play sends, in order: say PCM samples (one packet per packet time, the last
one shorter when the samples do not fill it), stay silent for a duration, send a telephone
event (RFC 4733: a code, a duration, a volume), hold until resumed, restart the stream.
A verb sends nothing outside its own time on the stream's timeline.

**Play**:
One script being sent by a stream. Its first packet is due at the instant it starts, or
at the end of the previous packet's frame when that is later, so two plays back to back
continue one talkspurt and a silence of the play before is not waited out. It ends at its
last packet's instant, or at the end of a trailing silence or hold. A later play replaces
what is left of it; an event it was sending is ended first by its three finals with the
E bit, the first due at once, stating how long the event lasted.

**Event packet**:
One packet of a telephone event, due once the event lasted the duration it states (RFC
4733 §2.3.5): the updates one packet time apart from one packet time after the start, the
final at the event's end, then twice again a packet time apart.
_Avoid_: "playback", which suggests a recording.

**Numbering**:
A stream's SSRC with the first sequence number and the first timestamp it counts from
(RFC 3550 §5.1). The first is drawn from the stream's seed when the stream starts; a
restart draws the next, with another SSRC. Within a numbering the sequence number steps by
one per packet, audio and events alike, and the timestamp is the first timestamp advanced
by the ticks of the 8 kHz clock since the numbering began: it follows elapsed time across
a silence, a hold, an event and the time between two plays.

**Talkspurt**:
Audio packets each of which follows the previous audio packet with no gap on the timeline.
Its first packet carries the marker (RFC 3551 §4.1). A silence, a hold, an event, a restart
and an idle time between plays each end one; the audio after an event starts a new one.

**Seed**:
The 64-bit value a stream draws its numberings from, by a generator of the crate's own
(SplitMix64): one seed gives the same bytes for the same script, on every platform.

**Listener**:
What reads every datagram of an endpoint's two flows into what it heard: the datagrams of
each flow and their source addresses, the G.711 samples decoded in arrival order, the
telephone events (one per event, its segments joined, a late report of an earlier event
that ended ignored and counted), and per SSRC its reception figures, talkspurts, CNAME,
last SR and BYE. It holds at most a bounded number of SSRCs, addresses, samples and
events, and counts what it no longer keeps.

**Playout**:
The audio an endpoint plays of the G.711 packets its listener taped (`play_out`), as a
strict receiver plays it: each talkspurt one playout depth after its first packet arrived,
each packet at its timestamp's place within it; a packet later than its place not played,
the third late in a row re-anchoring its talkspurt one depth after its arrival; a copy
played once, another payload type not decoded, each counted; each source on its own once
two of its packets follow in sequence, a lone packet of another source not played, two
sources at once added as a mixer adds them; silence where no packet plays. A tape or
timeline past its bound plays out truncated, and says so.
_Avoid_: "jitter buffer" for this fixed-depth model.

**Frame comparison**:
The audio a listener played set against the audio a stream sent, frame by frame
(`media_harness::audio::heard_frames`): a frame is heard where a place between its sending
and one second after, past the copy of the frame before, holds its samples within 24 dB of
residual; the alignment follows a path that delays, renumbers, re-stamps or closes a gap.
Counted as the media figures count packets, it gives the packet model's cut and loss on an
untouched path.
