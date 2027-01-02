# The media rules gate a run and screen a capture

One crate that does no IO, `rtp-rules`, reads the media records of a run or of a capture. In a test, a gating finding
fails the run through the same waivers as an RFC finding. On a capture, the same rules say whether each
stream is fit to replay, and fail nothing.

- **Levels follow the reference.** An RFC MUST gates, a SHOULD is a note. What a network can cause before
  a capture point (a gap, a reordering, a copy, jitter) is a note on a capture and gates in a test, where
  every hop is recorded.
- **Some rules are this project's own, and say so**: one source per path at a time, media only between the
  addresses the two ends of a session hold, none on a closed direction, RTCP exempt (RFC 3264 §5.1, and §8.4 has
  no MUST NOT), none before an answer holds or after the session ended.
- **The signalling is an input, read from each sender's side.** An answer holds for the answerer when it
  leaves and for the offerer when it arrives. The rules crate reads no SIP. The harness derives the
  exchanges, early dialogs included, so no scene writes one by hand.
- **An element that does not touch RTP passes packets through.** What leaves a port must equal a packet
  that reached its paired port. What the signalling entitles to pass must leave.
- **What breaks a rule gates. What costs the listener time is measured**: the cut at the start, the longest
  silence and the loss in the middle, each against its own threshold.
- **Every allowance says what justifies it and is bounded by exactly that.** One packet beyond it fails the
  test. A reviewer holds a new allowance to this.

Checks on what the parties heard and on what a relay counted miss the packets themselves: their numbering,
their timing, their addresses, a hold that does not close, media after the call. The SIP rules read SIP
alone.
