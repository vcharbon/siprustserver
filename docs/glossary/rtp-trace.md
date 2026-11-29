# Media trace vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "Media trace
vocabulary". `rtp-trace` holds them: a pure crate that keeps one record per media datagram of a
trace and reads streams from the records. A recorder and a capture reader build the same records,
and the media rules read either.

**Media bind**:
An endpoint that a scene binds through the recording's media view
(`RecordingSignalingNetwork::media_view`, `Harness::media_element`, `Harness::bind_media_peer`):
a relay's port, a player's. A datagram between two media binds is media, whatever its content.
A datagram with a SIP bind, or with an address that no bind of the recording holds, at one end
is SIP.

**Media record**:
One datagram of a trace between two media binds (`MediaRecord`). It holds the trace's stamp and
instant of the send, the source and the destination, what `Seen::of` kept of the datagram, and
its fate.
For RTP that is the payload type, the marker, the sequence number, the timestamp, the SSRC, the
payload length without the padding, and the padding octets. For RTCP it is the first packet's
type, the set of packet types, the packet count, and the SSRC in the first four octets of the
first packet's body (the sender). For a datagram that `demux` and the `rtp-wire` readers do not
read as RTP or RTCP, it is the length of the datagram (an unreadable datagram), which belongs to
no flow. A record has a fixed size (136 bytes) and keeps no payload.

**Payload hash**:
The 64-bit FNV-1a hash (draft-eastlake-fnv) of an RTP payload without its padding, or of any
other whole datagram (`PayloadHash`). The function is fixed: a packet that an element forwards without a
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
first and of the last packet, the packets sent and how many of them were delivered, lost,
refused and of no fate seen, the payload types in the order of first use, and the stream events. A ladder draws a stream as one bar.
_Avoid_: "call leg", which is a SIP dialog.

**Stream event**:
What happened in a stream at one of its packets: the start; an SSRC change, when the stream
starts after every earlier stream on its source and destination sent its last packet (a stream
that starts while another runs there has no change); a marker after the first packet; the first
packet of an RFC 4733 event, by the telephone-event payload type that the reader names (the
event's code is in the payload, which a record does not keep); a gap, when the sender's silence
before a packet (between the two sends, so a lost packet makes no gap) is more than the
reader's threshold (100 ms by default); the stop.

## A capture's media

**Media statement**:
The first audio stream of one description, as one message of a capture's leg carried it
(`sip_pcap::media::Statement`): the leg, the message, its hop, its instant, its author (the
caller when its tag is the From tag of the leg's initial INVITE, else the callee) and what the
stream states (its RTP and RTCP addresses, direction, payload types and `rtpmap`s). A datagram of
a capture that is not SIP is media when a statement states its source or its destination
(ADR-0074).

**Attachment**:
The statement a capture's flow belongs to (`Attachment`): the statement of its destination in
force at its first packet (the latest made at or before it, else the earliest after it), or,
when no description states the destination, the statement of its source; and which of its ends
were stated, the source's, the destination's or both (`AnnouncedBy`). A call's media is the
records attached to its legs.

**Capture copy**:
One packet that a capture wrote twice: identical source, destination and bytes, by one probe
less than 1 ms apart (an interface seen twice), or by two probes less than the dedup window apart
once aligned. It is counted on its flow and not kept. A later copy by one probe is the sender's
repeat: a packet of its stream.
_Avoid_: "capture duplicate" for the sender's repeat.
