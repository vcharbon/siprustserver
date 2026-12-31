# RTP wire vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "RTP wire vocabulary".
`rtp-wire` holds them: a pure crate that reads and writes RTP and RTCP headers and RFC 4733
events, and reads no codec. `srtp` protects what it reads and writes.

**Serial number**:
An RTP sequence number (`Seq`, 16 bits) or timestamp (`Timestamp`, 32 bits).
Each wraps to 0 past its largest value, so the smaller wire value can be the
later one. A serial number is compared and subtracted only by RFC 1982
arithmetic: `distance` gives the signed steps from one to the other, and
`is_after` is true when that distance is positive. Two numbers half the space
apart are undefined in RFC 1982; neither is after the other. A serial number
has no plain integer order.
_Avoid_: "counter", which suggests an order that the wrap breaks.

**Extended sequence number**:
A sequence number with the wraps of its stream counted above it (RFC 3550
appendix A.1), held in 64 signed bits (`ExtendedSeq`). Within one
numbering, from the tracker's start or a restart to the next restart, its
plain integer order is the order of the stream. Across a restart it is not:
the new numbering may hold smaller numbers, and the tracker's count of
restarts tells the numberings apart. The first number of a numbering is its
own value. A late packet sent before that first number's wrap is negative. A
report block carries the low 32 bits (RFC 3550 §6.4.1).

**Arrival**:
What a sequence number is to its stream so far, as the `SeqTracker` tells it:
- in order: after the highest number so far, which it then becomes;
- a duplicate: the highest number so far, again;
- reordered: before the highest by fewer than `max_misorder`, a late packet or
  a copy of an earlier one;
- a jump: too far from the highest for either. The tracker does not move;
- a restart: the number after the last jump's. The source restarted its
  sequence, and the tracker counts again from this number, in a new
  numbering. The restart carries the jump's packet placed in that numbering,
  one before it.

Every arrival but a jump counts as received (RFC 3550 appendix A.1); a
restart resets the count to its own packet. The limits are `max_dropout`
3000 and `max_misorder` 100 by default (RFC 3550 appendix A.1). The tracker
validates no source by probation.

**Reception**:
What a receiver reports of one source (RFC 3550 appendix A.3), from a
snapshot of the tracker: the packets expected from the base to the highest
number, the packets received, the cumulative loss clamped to 24 signed bits,
and, since the previous snapshot of the same numbering, the packets expected
and received and the fraction lost in 1/256. Duplicates make the loss
negative.

**Padding-only packet**:
An RTP packet whose padding takes every byte after its header, so its payload
is empty. RFC 3550 appendix A.1 asks a valid padding count to be less than
the bytes after the header; `RtpPacket::parse` departs from it and reads the
packet, since such packets are real traffic. It reads a header extension that
ends the datagram the same way, which appendix A.1 also asks to leave bytes
after it.

**Compound packet**:
The RTCP packets of one datagram, one after the other (RFC 3550 §6.1). The
walk checks each packet's version, its header and its length within the
datagram, and its padding count within the packet; the first packet that
fails ends the walk. The walk does not check the rules of the whole compound
packet: the first packet an SR or an RR, padding on the last packet only, an
SDES CNAME present. Reduced-size RTCP (RFC 5506) does not keep the first two.
_Avoid_: "RTCP bundle", since BUNDLE is the SDP grouping of RFC 9143.

**Shared port**:
A port that carries the RTP and the RTCP of a stream (RFC 5761). The second
octet tells them apart: RTCP packet types 192 to 223 are RTCP, and an RTP
header shows those values only with the payload types 64 to 95, which a
shared port does not use. A datagram of another version than 2, such as STUN
or DTLS on a bundled port (RFC 7983), is neither.
_Avoid_: "muxed port", which also names the BUNDLE of several streams.

**Packet index**:
What a source's packet is counted by under one SRTP master key (RFC 3711
§3.3.1): the 16-bit sequence number with a 32-bit rollover counter above it.
The counter is on no packet: each end counts it from 0 by itself, on over a new
key while the sender's address is unchanged. A receiver that first hears a source just after its
first rollover finds the counter by trying 1; later it never does. An SRTCP
packet carries its own 31-bit index. One index is used once per key and source: the
sender refuses the packet that would use it again, and the receiver the one
that did, as it refuses an index too far behind the highest to tell.
_Avoid_: "extended sequence number", which counts from any first value and may
be negative.
