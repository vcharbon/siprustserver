//! The message sample of a call that ran unrecorded: its own message ladder,
//! from the tally every call keeps, and its outcome record. No message's
//! headers or body: the call kept none (recording every call is the memory
//! ADR-0021 rejects).

use std::fmt::Write as _;

use serde_json::Value;

use crate::mux::{ArrowKey, ArrowStat};

/// One call's message sample.
pub struct Page<'a> {
    pub scenario: &'a str,
    pub class: &'a str,
    pub case: &'a str,
    pub detail: Option<&'a str>,
    /// The call's arrows, in first-seen order.
    pub arrows: &'a [(ArrowKey, ArrowStat)],
    /// The call's outcome record, when the run writes them.
    pub record: Option<&'a Value>,
}

impl Page<'_> {
    /// The page: a heading naming the call's bucket and Call-IDs, its
    /// detail, one row per arrow (offset from call start, copies received,
    /// copies re-sent), then the record.
    pub fn render(&self) -> String {
        let mut out = String::from(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>message sample</title>\
             <style>body{font-family:sans-serif;margin:1.5em}table{border-collapse:collapse}\
             td,th{border:1px solid #ccc;padding:2px 8px;text-align:left}\
             pre{background:#f6f6f6;padding:8px;white-space:pre-wrap}</style></head><body>",
        );
        let _ = write!(
            out,
            "<h1>{} · {} · {}</h1><p>A message sample: the call ran unrecorded, so this page \
             holds its messages as the call's tally counted them, without headers or bodies.</p>",
            esc(self.scenario),
            esc(self.class),
            esc(if self.case.is_empty() { "-" } else { self.case })
        );
        if let Some(record) = self.record {
            let mut ids = vec![record["call_id"].as_str().unwrap_or("?").to_string()];
            for leg in record["legs"].as_array().into_iter().flatten() {
                let (role, id) = (leg["role"].as_str(), leg["call_id"].as_str());
                ids.push(format!("{}: {}", role.unwrap_or("?"), id.unwrap_or("?")));
            }
            let _ = write!(out, "<p>Call-IDs: {}</p>", esc(&ids.join(" · ")));
        }
        if let Some(detail) = self.detail {
            let _ = write!(out, "<p>{}</p>", esc(detail));
        }
        out.push_str(
            "<table><tr><th>from</th><th>to</th><th>message</th><th>#</th><th>at ms</th>\
             <th>copies received</th><th>re-sent</th></tr>",
        );
        for (key, stat) in self.arrows {
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.0}</td><td>{}</td>\
                 <td>{}</td></tr>",
                esc(&key.from),
                esc(&key.to),
                esc(&key.label),
                key.nth,
                stat.offset_ms_sum / stat.count.max(1) as f64,
                stat.duplicates,
                stat.resent
            );
        }
        out.push_str("</table>");
        if let Some(record) = self.record {
            let text = serde_json::to_string_pretty(record).unwrap_or_default();
            let _ = write!(out, "<h2>Outcome record</h2><pre>{}</pre>", esc(&text));
        }
        out.push_str("</body></html>");
        out
    }
}

/// `s` with the HTML-special characters escaped.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The page names the bucket and every Call-ID, lists each arrow once
    /// with its copies, and escapes what it quotes.
    #[test]
    #[ignore = "slow lane: loadgen"]
    fn the_page_lists_the_arrows_and_the_record() {
        let key = ArrowKey { from: "alice".into(), to: "SUT".into(), label: "ACK".into(), nth: 1 };
        let stat = ArrowStat { count: 1, duplicates: 0, resent: 0, offset_ms_sum: 42.0 };
        let record = json!({ "call_id": "c<1>", "legs": [{ "role": "bob", "call_id": "b1" }] });
        let page = Page {
            scenario: "basic_call",
            class: "timeout",
            case: "alice@established",
            detail: Some("waited for <BYE>"),
            arrows: &[(key, stat)],
            record: Some(&record),
        }
        .render();
        assert!(page.contains("basic_call · timeout · alice@established"), "{page}");
        assert!(page.contains("Call-IDs: c&lt;1&gt; · bob: b1"), "{page}");
        assert!(page.contains("<td>ACK</td><td>1</td><td>42</td><td>0</td>"), "{page}");
        assert!(page.contains("waited for &lt;BYE&gt;"), "{page}");
        assert!(!page.contains("<BYE>"), "{page}");
    }
}
