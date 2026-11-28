# Media trace vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "Media trace
vocabulary". `rtp-trace` holds them: a pure crate that keeps one record per media datagram of a
trace and reads streams from the records. A recorder and a capture reader build the same records,
and the media rules read either.

**Media record**:
One RTP or RTCP datagram of a trace (`MediaRecord`). It holds the trace's stamp and instant of
the send, the source and the destination, what `Seen::read` kept of the datagram, and its fate.
For RTP that is the payload type, the marker, the sequence number, the timestamp, the SSRC, the
payload length without the padding, and the padding octets. For RTCP it is the first packet's
type, the set of packet types, the packet count, and the SSRC in the first four octets of the
first packet's body (the sender). A record has a fixed size (136 bytes) and keeps no payload.
A datagram that `demux` and the `rtp-wire` readers do not read as RTP or RTCP is not media.

**Payload hash**:
The 64-bit FNV-1a hash (draft-eastlake-fnv) of an RTP payload without its padding, or of a whole
RTCP datagram (`PayloadHash`). The function is fixed: a packet that an element forwards without a
change has the same hash on the hop in and on the hop out.

**Fate**:
What became of a recorded datagram: in flight (no delivery and no loss seen, as a capture sees
every packet), delivered (with the stamp and instant of the delivery), lost (the loss model
discarded it, on the sending or the receiving side), or refused (the send failed, or the taker's
inbox was full, closed or had no endpoint).

**Flow**:
One direction of media for one source: the source address, the destination address and the SSRC
(`Flow`). An RTP packet is in the flow of its SSRC, an RTCP compound in the flow of its sender.
A trace answers a flow from an index, without a scan of every record.

**Stream**:
The RTP packets of one flow, viewed as one span (`StreamView`): the stamp and instant of the
first and of the last packet, the packets sent and lost, the payload types in the order of first
use, and the stream events. A ladder draws a stream as one bar.
_Avoid_: "call leg", which is a SIP dialog.

**Stream event**:
What happened in a stream at one of its packets: the start; an SSRC change, when the stream's
SSRC is new on its source and destination; a marker after the first packet; the first packet of
an RFC 4733 event, by the telephone-event payload type that the reader names (the event's code
is in the payload, which a record does not keep); a gap, when the silence before a packet is
more than the reader's threshold (100 ms by default); the stop.
