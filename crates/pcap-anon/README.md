# pcap-anon

`pcap-anon` makes a SIP capture shareable. It reads the flows document that
`sipflow --json` (crate `sip-pcap`) writes from a capture, replaces every
identity in it with a fake, checks that nothing of the raw document is left,
and writes the anonymised document. `sipflow --to-pcap` turns that document
back into a capture file. It is offline tooling. No runner links it.

The anonymiser knows nothing of a network until you tell it. You give it three
files: a numbering plan, a network profile and a reading. You also name a seed
file, which the tool writes and keeps. Treat it like a password, since it
inverts the mapping. The seed never appears in the output. `pcap-anon --help`
says what each file holds and which addresses become fakes.

## Run it

```sh
sipflow --json --reading my.reading capture.pcapng > capture.flows.json

# One anonymised document, checked, under a new seed kept at capture.seed:
pcap-anon anonymize capture.flows.json capture.anon.flows.json \
  --plan my.plan.json --reading my.reading --profile my.profile.json \
  --seed-file capture.seed --fresh-seed --verify

# A corpus entry: the anonymised document, the callflow text and a summary:
pcap-anon auto capture.flows.json out/ --capture capture \
  --plan my.plan.json --profile my.profile.json --reading my.reading \
  --seed-file capture.seed --verify

sipflow --to-pcap capture.anon.flows.json --out capture.anon.pcap
```

## A plan to start from

```json
{
  "default_cc": "28",
  "countries": [
    { "cc": "1", "nsn_len": 10 },
    { "cc": "28", "nsn_len": 8, "national_prefix": "0", "short_len": 5 }
  ],
  "trunks": [{ "prefix": "15550", "len": 7 }],
  "private_len": { "min": 4, "max": 7 },
  "max_composed_prefix": 6,
  "fake_prefix": "000"
}
```

Each field is described in [src/plan.rs](src/plan.rs), and the profile's in
[src/profile.rs](src/profile.rs). The report counts the numbers the plan does
not recognise (`unrecognised`). It fakes them all the same. A plan that names
their form gives one fake to every form of one number.

## What a shared capture still shows

Kept on purpose:

- the protocol counters (CSeq, RSeq/RAck, Content-Length, Expires and the
  other counter fields, the SDP
  `o=` session id and version) and ports;
- the media types of the message and of each part, with their `charset`,
  `type`, `version` and `base` parameters;
- the protocol vocabulary, with the data type of an emergency call (RFC 7852)
  wherever it names a purpose, a media type or an info package;
- the protocol text: a reason phrase, a Reason or Warning text, media-server
  control values;
- the special-use host names (`invalid`, `test`, `example`, `localhost`), the
  documentation addresses and one-character names;
- the private addresses, unless `--all-addresses`, and what the profile keeps;
  every address, under `--keep-addresses`;
- the country code of a number, the trunk id of a dial form the plan names, and
  the first digits of a number the plan does not recognise;
- the dates: the capture instants and the `Date` header;
- the length and the punctuation of a display name;
- the figures of each RTP stream, which the document holds beside the
  messages: its SSRC, its payload types, its packet counts and losses, and
  the instants of its first and last packets, its silences and its telephone
  events. Neither the media nor the digit of such an event is in it.

The tool does not handle these. Read the output before it leaves your hands:

- **A User-to-User payload with no `encoding` parameter, or one other than
  `hex`, `ascii`, `text` and `base64`.** It stays in clear, and `--verify`
  does not search it. Where the run reports `UUI skipped` above 0, read those
  headers before you share the file.
- **The SDP lines that set up the media**: `k=` and the attributes listed as
  `MEDIA_ATTRIBUTES` in [src/rewrite/fields.rs](src/rewrite/fields.rs). Only
  the IP addresses in them become fakes, as elsewhere. These stay in clear,
  and `--verify` does not report them: the media keys (`k=`, `a=crypto`), the
  ICE credentials (`a=ice-ufrag`, `a=ice-pwd`), the certificate fingerprint
  (`a=fingerprint`), the stream names (`a=msid`, `a=mid`), the codec
  parameters (`a=fmtp`), the URL of an `a=extmap`, and the SSRC with its CNAME
  (`a=ssrc`). Any of them can hold a name or a phone number. A host name stays
  too, but elsewhere than in `a=extmap` `--verify` refuses the document for it.
- A user part under four digits, such as a short code (`sip:118@...`).
- An identity that a peer typed into protocol text, for example a name in a
  reason phrase.
- A value that is hex-encoded outside a User-to-User payload, and the
  letters of a text User-to-User payload.
- The shape of each line of a redacted body part: its length, and where its
  spaces, digits and punctuation stand.
- The path of a URL, and the free words of a vendor header value outside a
  quoted string.
- In a header the tool does not know, a number written with separators
  between its digit groups, or a private number shorter than six digits: it
  is neither mapped nor reported, in clear or in base64.
- The words of an identifier that are shorter than four characters.
- A free-text word in a media type's parameter that no pass knows, and a
  digit run inside a media type.
- A datagram that the parser refuses: only its addresses and digit runs are
  rewritten. The leak check still reads all of it.

Two different numbers can get the same fake, and a short fake can appear
inside a long one. The run counts these cases and reports them. It does not
fail on them.
