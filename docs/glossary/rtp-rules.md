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

**Tolerance**:
The slack of the rules that compare instants: the send interval against the timestamp step, the
delay of an element, the grace after signalling closes a path. The exact tolerance is for the
paused clock. The capture tolerance allows a few milliseconds. A trace's instants are whole
milliseconds, so the interval check always allows one millisecond more.
