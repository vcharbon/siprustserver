//! The text `sipflow --help` prints past its flags.

/// What `--help` says past the flags: how a review's hit reads
/// per use.
pub const EXAMPLES: &str = "\
A hit of --rfc, under its ladder (`rfc #<call> …` with --list):
  <rule> emitter=<ip:port> role=<topology> side=platform|peer taker=<ip:port> cseq=<cseq>
  leg=<Call-ID> @ <the message it stands on> <evidence as JSON>
  A rule that had an occasion has a line in the summary on stderr.

A datagram captured twice (same bytes within 200 ms) is read once. The clocks of a merged
capture's probes are aligned first: one `# aligned-probe=` line for each stretch.

Examples:
  sipflow capture.pcap --list                          one line for each call
  sipflow capture.pcap --call-id 7f3a --full           ladders with the raw messages
  sipflow ring-dir/ --final-status none                the calls that got no final
  sipflow capture.pcap --ruri 15550100 --sut 192.0.2.9 --rfc
  sipflow capture.pcap --sut auto --rfc --rfc-json review.json --rfc-doc review.flows.json
  sipflow ring0.pcap ring1.pcap --contiguous 60000 --json > capture.flows.json
  sipflow --to-pcap capture.anon.flows.json --out capture.anon.pcap
  sipflow index capture.flows.json                     writes capture.flows.json.idx
  sipflow get capture.flows.json --call-id <whole Call-ID> [--cseq 2 --method BYE] [--raw]
  Each of the last two has its own --help.";
