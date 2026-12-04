# Media rules vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "Media rules
vocabulary". `rtp-rules` holds them: a pure crate that checks a media trace (the records of
`rtp-trace`) against the media rules. A test and a capture screen use the same rules.

**Media rule**:
A rule over a media trace, with a token (`media-sequence`) and a reference (an RFC section, or
"this project's rule"). The rules inside a flow check the sequence numbers, the timestamps
against the send instants, the marker, the SSRC of a path, the RFC 4733 events and RTCP.

**Media finding**:
One kind of fact on one flow, at the first packet that shows it: the rule, the kind, the level,
the flow, the stamp and the instant of that packet, and a short fact (`sequence 1042 after
1040`). The later packets that show the same kind on the same flow increase its count. The
checker does not repeat the finding.

**Purpose**:
What a check is for. **Screening** reads a capture: a finding tells the capture's quality and
fails nothing. **Asserting** reads a test's trace: a gating finding fails the test. A kind that
the network before a capture point can cause (loss, reordering, a copy, jitter) is a note when
screening. In a test, every hop is recorded, so that kind gates.

**Level**:
How much a finding weighs: gating (a breach: it fails a test, it makes a capture's stream unfit)
or advisory (a note). An RFC MUST is gating, an RFC SHOULD is advisory.

**Fitness**:
A screened stream's result: fit (no finding), fit with notes (advisory findings only), or unfit
(a gating finding).

**Explained gap**:
Sequence numbers that a flow skips and that the trace records lost or refused on an earlier hop
(`SequenceLoss`). It is a note. A gap that the trace does not explain gates a test.

**Signalling (of the media rules)**:
What the rules against the signalling read: each session's exchanges, in the order their offers
were sent, and its end (the end that ended it, sent and delivered). A description names its
author (its dialog end), when it was sent and delivered, where its author receives RTP and RTCP,
its direction and its payload types. The caller fills it; the crate reads no SIP and no SDP. A
harness reads it off its recorded SIP: one session per Call-ID, the first audio stream of each
SDP body, every copy of one message folded into one.

**Exchange (of the media rules)**:
An offer and its outcome: answered, refused or pending (RFC 3264). An answer puts both
descriptions in force at once, for the answerer at its send and for the offerer at its delivery;
the addresses it replaces stay heard for the grace. A refused or pending offer changes nothing.

**Element (of the media rules)**:
A named set of ports that forwards media without touching RTP, such as a relay. Its **pairs**,
each from an instant, state which two ports forward to each other; pairing a port again ends its
former partner's pair. Every copy out of a port must equal a packet that reached the port paired
with it at that packet's arrival, within the delay bound, and go to none but that pair's party;
what it did not forward is counted per hop in (**Forwarding**: sent, lost, refused, forwarded,
not forwarded).

**Party of a port**:
An address that sent to an element's port, or that the port forwarded a copy to, since the
port's latest pair was stated. A copy toward a party of another port, and not of its own, is
crossed.

**Owed packet**:
A packet in an element that the element must forward: the trace saw it reach the element, it
passed the rules against the signalling, and at its arrival its sender is the peer in force for
the port it reached and both of the element's legs (that port, the port paired with it) hold,
each by the end its leg's offerer follows then (never an answer given aside or displaced),
with no exchange under way and not ended past the grace, the far leg open toward its peer. An
exchange is under way from its offer's send, or from the send of the later answer that opens
it, until both ends know its outcome, plus the grace. Kept, it is not-forwarded, charged to the
element, and gates a test that asserts; where the test measures it is counted in the media
measure of its flow (ADR-0072 §11). Any other kept packet is dropped, a note.

**Tolerance**:
The slack of the rules that compare instants: the send interval against the timestamp step, the
delay of an element, the grace after signalling closes a path. The exact tolerance is for the
paused clock. The capture tolerance allows a few milliseconds. A trace's instants are whole
milliseconds, so the interval check always allows one millisecond more.
