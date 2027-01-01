//! A run's draws as JSON lines, `draws.jsonl`: what each call was drawn as,
//! written at the run's end and read back by a judge that has the run's
//! directory alone. One line per call: its `token`, `seed`
//! ([`crate::out::seed_text`]), `call_id`, `desc`, `refusals` (each
//! `{requester, method, code, body}`, the `body` digest as 16 hex digits,
//! the way a call-outcome record names it), `unanswered` where it leaves a
//! request so (each `{requester, method}`) and `final_within_ms`.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sip_message::generators::InDialogMethod;
use sip_message::method::Method;

use crate::out::{parse_seed, seed_text};
use crate::stamp::{Drawn, Refusal, Requester};

/// The file's name under a run's directory.
pub const DRAWS: &str = "draws.jsonl";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    token: String,
    seed: String,
    call_id: String,
    desc: String,
    refusals: Vec<RefusalLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unanswered: Vec<UnansweredLine>,
    final_within_ms: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalLine {
    requester: Requester,
    method: String,
    code: u16,
    body: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnansweredLine {
    requester: Requester,
    method: String,
}

impl Line {
    fn of(token: &str, d: &Drawn) -> Self {
        let refusal = |(requester, method, code, body): &Refusal| RefusalLine {
            requester: *requester,
            method: method.to_string(),
            code: *code,
            body: body.map(|b| format!("{b:016x}")),
        };
        Line {
            token: token.to_string(),
            seed: seed_text(d.seed),
            call_id: d.call_id.clone(),
            desc: d.desc.clone(),
            refusals: d.refusals.iter().map(refusal).collect(),
            unanswered: d
                .unanswered
                .iter()
                .map(|(requester, method)| UnansweredLine {
                    requester: *requester,
                    method: method.to_string(),
                })
                .collect(),
            final_within_ms: d
                .final_within
                .map(|b| u64::try_from(b.as_millis()).unwrap_or(u64::MAX)),
        }
    }

    fn drawn(self) -> Result<(String, Drawn), String> {
        let seed = parse_seed(&self.seed).ok_or_else(|| format!("seed {:?}", self.seed))?;
        let refusals = self.refusals.into_iter().map(refusal).collect::<Result<_, _>>()?;
        let unanswered = self
            .unanswered
            .into_iter()
            .map(|u| Ok((u.requester, in_dialog("unanswered", &u.method)?)))
            .collect::<Result<_, String>>()?;
        let draw = Drawn {
            seed,
            call_id: self.call_id,
            desc: self.desc,
            refusals,
            unanswered,
            final_within: self.final_within_ms.map(Duration::from_millis),
        };
        Ok((self.token, draw))
    }
}

/// The method of a request a draw names as one it `meets` so: one a request
/// inside a dialog may carry, the only ones a draw names.
fn in_dialog(meets: &str, method: &str) -> Result<&'static str, String> {
    let known = method.parse::<Method>().ok().and_then(|m| InDialogMethod::try_from(&m).ok());
    known
        .map(|m| m.as_str())
        .ok_or_else(|| format!("{meets} method {method:?}: no in-dialog request"))
}

/// A refusal read back.
fn refusal(r: RefusalLine) -> Result<Refusal, String> {
    let method = in_dialog("refusal", &r.method)?;
    let body = r
        .body
        .map(|b| u64::from_str_radix(&b, 16).map_err(|_| format!("refusal body {b:?}")))
        .transpose()?;
    Ok((r.requester, method, r.code, body))
}

/// Write `draws` (by call token, as [`crate::take_drawn`] gives them) to
/// `path`, one line each.
pub fn write_draws(path: &Path, draws: &BTreeMap<String, Drawn>) -> std::io::Result<()> {
    let mut text = String::new();
    for (token, d) in draws {
        text += &serde_json::to_string(&Line::of(token, d)).map_err(std::io::Error::other)?;
        text.push('\n');
    }
    std::fs::write(path, text)
}

/// The draws `path` holds, by call token; an error names the line it could
/// not read.
pub fn read_draws(path: &Path) -> Result<BTreeMap<String, Drawn>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let at = |i: usize, e: String| format!("{}:{}: {e}", path.display(), i + 1);
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            let line: Line = serde_json::from_str(l).map_err(|e| at(i, e.to_string()))?;
            line.drawn().map_err(|e| at(i, e))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("callfuzz-draws-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Every field of a draw reads back as written: each requester, a body
    /// digest and none, a request left unanswered and none, a bound and none.
    #[test]
    fn a_draw_reads_back_as_written() {
        let draws = BTreeMap::from([
            (
                "t1".to_string(),
                Drawn {
                    seed: 0xab,
                    call_id: "fz-00000000000000ab-0-1@fuzz.invalid".into(),
                    desc: "a draw final<=900ms".into(),
                    refusals: vec![
                        (Requester::Caller, "INFO", 415, Some(0x0f)),
                        (Requester::Callee, "INVITE", 488, None),
                        (Requester::Either, "UPDATE", 491, None),
                    ],
                    unanswered: vec![(Requester::Caller, "PRACK")],
                    final_within: Some(Duration::from_millis(900)),
                },
            ),
            (
                "t2".to_string(),
                Drawn {
                    seed: u64::MAX,
                    call_id: "c2".into(),
                    desc: String::new(),
                    refusals: Vec::new(),
                    unanswered: Vec::new(),
                    final_within: None,
                },
            ),
        ]);
        let path = dir().join("roundtrip.jsonl");
        write_draws(&path, &draws).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#""body":"000000000000000f""#), "{text}");
        assert_eq!(read_draws(&path).unwrap(), draws);
        std::fs::remove_file(&path).unwrap();
    }

    /// A refusal of a request no dialog carries is refused, naming its line.
    #[test]
    fn a_refusal_of_no_in_dialog_request_is_refused() {
        let path = dir().join("ack.jsonl");
        let line = r#"{"token":"t","seed":"0x1","call_id":"c","desc":"","refusals":[{"requester":"caller","method":"ACK","code":400,"body":null}],"final_within_ms":null}"#;
        std::fs::write(&path, format!("{line}\n")).unwrap();
        let e = read_draws(&path).unwrap_err();
        assert!(e.contains("ack.jsonl:1:") && e.contains("\"ACK\""), "{e}");
        std::fs::remove_file(&path).unwrap();
    }
}
