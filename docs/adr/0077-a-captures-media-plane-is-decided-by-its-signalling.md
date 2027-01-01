# A capture's media plane is decided by its signalling

A datagram of a capture that is not SIP is media when its source or its destination is an address that a
session description of the same capture states: the RTP address of its first audio stream, or the RTCP
address. Every other datagram is counted and left unread. A recorded run knows a datagram's plane from
the bind that sent it (ADR-0081). A capture has no bind, and its signalling is the only statement it
holds of where media flows.

- **A stream belongs to the description in force at its first packet.** That names its leg, its hop and
  the party that receives it.
- **The media rules screen it** (ADR-0082), each hop of the call as a session of its own. An element is
  judged as a relay only where its own descriptions show that it puts itself between two hops. The
  verdict says what the rules found and never guesses the kind of element: one that rewrites SSRC or
  numbering is screened as inventing packets.
- **What the capture missed is not judged.** A hop whose initial INVITE is not in the capture says
  `start_unseen`, and no time is measured from its answer.
- **The flows document carries each stream's figures and verdict, and no payload hash.** A hash names its
  payload to whoever holds a candidate: an RFC 4733 payload is four octets, so its hash gives the digit
  that was pressed. Neither the summary nor a replay of the stream's shape needs one.
