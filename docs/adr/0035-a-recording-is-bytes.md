# A recording is bytes; a frozen body compares byte for byte

A datagram stays bytes from the socket to the recording and to the comparison. Text is a way to show
it, never the stored form, and nothing decodes it with a loss.

- **One form on disk, chosen by the bytes.** `raw` where the whole datagram is UTF-8, `head` and
  `body_b64` where only the body is not, `raw_b64` where the head is not either. Beside it stands the
  body's layout: media type, length, MIME parts by offset. Captures and recordings share it and one
  decoder.
- **The whole datagram is kept**, with the bytes past its `Content-Length` (RFC 3261 §18.3 discards
  them, but the wire carried them). Comparisons read the body that the layout bounds.
- **A frozen body compares bytes.** `sdp` and `xml` comparisons decode both sides as strict UTF-8
  first. A multipart body compares part by part.
- **No rule names a media type to say what is binary.** Whether a payload is text is a fact of its
  bytes.

A lossy text form loses a body that is not UTF-8, and such a body can then not be compared with the
captured one.

The viewer core keeps a reader of its own for the three forms. It is browser code that validates
nothing, and the one exception to a single decoder.

## Rejected

- **Text with replacement characters.** The body cannot be compared any more.
- **A list of binary media types, or a second frozen mode.** The bytes already tell.
