//! A fuzz run's output, one schema whatever lane ran it, built for `jq`: four
//! files under the run's directory, written by [`Output`] alone.
//!
//! - `verdict.json`, one object: the [`Run`] (`run`, `lane`, `seed`,
//!   `faults`, `sut`, `system_addresses` (the system's others than `sut`,
//!   absent where none is stated), `asked`, `placed`, `wall_s`, `error`,
//!   `notes` (the lines the lane says of the run, absent where none)),
//!   `failed` (the calls a finding names), `verdict` (`PASS`, `FINDINGS` or `ERROR`), each
//!   check's [`Counts`], `judged` in the check's own unit (calls, datagrams,
//!   requests, or 1 for a check of the run) and `failed` its findings, under
//!   `black_box` (the wire and the inputs the fuzzer controls) or
//!   `sut_internal` (inside a system under test the lane manages; absent
//!   when it runs none), and `signatures`, one [`Signature`] per failure
//!   mode, most findings first: its `findings`, its `calls`, the calls it is
//!   the `first` finding of, and the `words` of their draws the passing calls
//!   seldom hold, where the lane states every call's draw.
//! - `findings.jsonl`, one [`Finding`] per failed check, a call's or the
//!   run's: `run`, `sig`, `check`, `clause`, `shape`, `phase`, `step`,
//!   `rule`, `expected`, `observed`, `at_ms` (when the call showed it, on
//!   the clock of `messages.jsonl`, absent where not known), `seed`,
//!   `call_id`, `draw`, `ladder`, `replay`. `sig` ([`signature`]) hashes
//!   check, clause, rule and step (a timeout's step left out), counters
//!   stripped: one failure mode is one signature across calls and runs.
//! - `messages.jsonl`, one [`Message`] per datagram of the calls [`Keep`]
//!   keeps (every failing call, or every call): `seed`, `call_id`, `t_ms`,
//!   `leg`, `src`, `dst`, `fault` (`dup`, `late`, `dropped` or null),
//!   `repeat` (the same bytes went from `src` to `dst` earlier in the call:
//!   a retransmission, or the network's copy), `kind`, `method`, `status`, `cseq`,
//!   `headers`, `body`, and the exact bytes as `raw` (or `head` and
//!   `body_b64`, or `raw_b64`, for bytes that are no UTF-8).
//! - `TRIAGE.md`, from the three: the run's line, the checks, a row per
//!   signature, each failed call counted under the first finding it shows,
//!   then per signature that leads a call what follows it, the words of the
//!   draw that tell its calls, one of its findings and that call's
//!   [`ladder`].
//!
//! A seed is spelled `0x` and 16 hex digits everywhere ([`seed_text`]); a call
//! no seed drew is named by its Call-ID ([`RunFiles::messages_of`]). The
//! `callfuzz-out` binary judges a load generator's run from its records, its
//! draws and its whole message log ([`judge`]) and reads a run back: a call's
//! ladder, its pcapng, the signatures new against a baseline run, two runs of
//! the same calls side by side ([`compare`]), `TRIAGE.md` again. It also feeds
//! the writer from JSON lines ([`ingest`]).
//!
//! ```text
//! # the failure modes of a round of runs, most frequent first
//! cat <round>-*/findings.jsonl | jq -r '[.sig,.check,.clause,.step]|@tsv' | sort | uniq -c | sort -rn
//! # the signatures a run meets and its baseline does not
//! comm -13 <(jq -r .sig base/findings.jsonl | sort -u) <(jq -r .sig new/findings.jsonl | sort -u)
//! # one call's datagrams, the network's faults marked
//! jq -r 'select(.seed=="0x…") | [.t_ms,.leg,(.method // .status),.cseq,.fault] | @tsv' messages.jsonl
//! # the bodies of its INFO requests
//! jq -r 'select(.seed=="0x…" and .method=="INFO") | .body' messages.jsonl
//! ```

mod baseline;
mod compare;
mod finding;
mod ingest;
mod judge;
mod ladder;
mod log;
mod message;
mod order;
mod pcap;
mod read;
mod record;
mod triage;
mod verdict;
mod words;
mod writer;

pub use baseline::{new_against, row as signature_row};
pub use compare::{compare, Side};
pub use finding::{
    parse_seed, seed_text, signature, signature_step, strip_counters, Finding, Section, TIMEOUT,
};
pub use ingest::ingest;
pub use judge::{costs, judge, MESSAGE_LOG, RECORDS};
pub use ladder::ladder;
pub use log::{read_log, Logged};
pub use message::{Datagram, Fault, Header, Message};
pub use pcap::capture;
pub use read::{RunFiles, FINDINGS, MESSAGES, TRIAGE, VERDICT};
pub use record::{join_findings, record_findings, ACCOUNTING, ENDING, OUTCOME};
pub use triage::render as triage;
pub use verdict::{Counts, Run, Signature, Verdict};
pub(crate) use words::tokens;
pub use words::Word;
pub use writer::{Call, Commands, Keep, Output};

pub(crate) use judge::LOAD_RESULT;
pub(crate) use order::{by_call, by_call_id};
pub(crate) use writer::shell_word;

#[cfg(test)]
mod ends_tests;
#[cfg(test)]
mod tests;
