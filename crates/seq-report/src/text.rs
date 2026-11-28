//! The `global.txt` companion — a plain-text rendering of the unified timeline.
//!
//! One line per row, in `(at_ms, seq)` order, tagged with the plane so SIP,
//! replication, lifecycle and views events are distinguishable in a terminal. A
//! lifecycle row renders as a centred `=== … ===` band (the ha-harness
//! text band); a belief change renders as a `[VIEW]` line on its
//! observer. Message rows carry their detail (full wire text for SIP) indented
//! under the line so the file is self-contained. The views table and the
//! disagreements list close the file, mirroring the HTML report.

use crate::plane;
use crate::views::{disagreements, views_table, ViewChange};
use crate::{format_relative, Item, RowKind, SeqDoc, SeqRow};

const SEP_WIDTH: usize = 80;

/// Render the whole [`SeqDoc`] as the unified `global.txt`.
pub fn render_global_txt(doc: &SeqDoc) -> String {
    let base = doc.base_ms();
    let mut out = String::new();

    // Header.
    out.push_str(&"=".repeat(SEP_WIDTH));
    out.push('\n');
    out.push_str(&format!("  Unified sequence: {}\n", doc.title));
    out.push_str(&format!("  Status: {}\n", if doc.passed { "PASS" } else { "FAIL" }));
    out.push_str(&format!("  Lanes: {}\n", lane_line(doc)));
    // The HTTP and media counts and legend entries appear only where the doc
    // has the plane, so a SIP-only timeline renders as before.
    let http = count(doc, |k| matches!(k, RowKind::Http { .. }));
    let media = count(doc, |k| matches!(k, RowKind::Media { .. }));
    out.push_str(&format!(
        "  Rows: {}  (sip={}, repl={}, lifecycle={}{}{})\n",
        doc.rows.len(),
        count(doc, |k| matches!(k, RowKind::Sip { .. })),
        count(doc, |k| matches!(k, RowKind::Repl { .. })),
        count(doc, |k| matches!(k, RowKind::Lifecycle)),
        if http > 0 { format!(", http={http}") } else { String::new() },
        if media > 0 { format!(", media={media}") } else { String::new() },
    ));
    if !doc.views.is_empty() {
        out.push_str(&format!("  View changes: {}\n", doc.views.len()));
    }
    out.push_str(&"=".repeat(SEP_WIDTH));
    out.push('\n');
    if let Some(desc) = doc.description.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        out.push('\n');
        for line in desc.split('\n') {
            out.push_str(&format!("  {line}\n"));
        }
    }
    out.push_str(&"-".repeat(SEP_WIDTH));
    out.push('\n');

    // Legend so the plane tags are self-describing.
    out.push_str(
        "  legend: [SIP] request/response · [REPL] replication frame · \
         [VIEW] belief change · === lifecycle ===",
    );
    if http > 0 {
        out.push_str(" · [HTTP] exchange");
    }
    if media > 0 {
        out.push_str(" · [RTP ] stream event");
    }
    out.push('\n');
    out.push_str(&"-".repeat(SEP_WIDTH));
    out.push('\n');

    for item in doc.sorted_items() {
        match item {
            Item::Row(row) => render_row(&mut out, row, base, doc),
            Item::View(v) => render_view(&mut out, v, base),
        }
    }

    if !doc.anomalies.is_empty() {
        out.push('\n');
        out.push_str(&"-".repeat(SEP_WIDTH));
        out.push('\n');
        out.push_str(&format!("Anomalies ({}):\n", doc.anomalies.len()));
        for a in &doc.anomalies {
            let lane = a.lane.as_deref().map(|l| format!(" [{l}]")).unwrap_or_default();
            let sev = if a.is_gating() { "GATING " } else { "advisory " };
            out.push_str(&format!("  • {sev}{}{lane}: {}\n", a.check, a.detail));
        }
    }

    render_views_sections(&mut out, doc, base);

    out
}

/// The views table + the disagreements list — the same two views the HTML
/// report renders under the diagram.
fn render_views_sections(out: &mut String, doc: &SeqDoc, base: i64) {
    if doc.views.is_empty() {
        return;
    }
    let table = views_table(&doc.views);
    out.push('\n');
    out.push_str(&"-".repeat(SEP_WIDTH));
    out.push('\n');
    out.push_str("Views — what each observer believed (‡ = observers disagree):\n");
    out.push_str(&format!(
        "  {:<14} {:<10} {}\n",
        "time",
        "subject",
        table.observers.iter().map(|o| format!("{o:<24}")).collect::<Vec<_>>().join(""),
    ));
    for row in &table.rows {
        let cells: String = row
            .cells
            .iter()
            .map(|c| match c {
                Some(cell) => {
                    let mark = if cell.changed { "*" } else { " " };
                    format!("{:<24}", format!("{mark}{}", cell.belief))
                }
                None => format!("{:<24}", "—"),
            })
            .collect();
        out.push_str(&format!(
            "{} {:<14} {:<10} {cells}\n",
            if row.disputed { "‡" } else { " " },
            format_relative(row.at_ms - base),
            row.subject,
        ));
    }

    let conflicts = disagreements(&doc.views);
    out.push('\n');
    out.push_str(&format!("Disagreements ({}):\n", conflicts.len()));
    if conflicts.is_empty() {
        out.push_str("  (none — every observer agreed about every subject)\n");
    }
    for d in &conflicts {
        let until = match d.to_ms {
            Some(t) => format_relative(t - base),
            None => "end of run".to_string(),
        };
        out.push_str(&format!(
            "  • {} .. {} about {}:\n",
            format_relative(d.from_ms - base),
            until,
            d.subject,
        ));
        for (observer, belief, signal) in &d.holders {
            out.push_str(&format!("      {observer} believes {belief} ({signal})\n"));
        }
    }
}

/// One belief change, named by its observer.
fn render_view(out: &mut String, v: &ViewChange, base: i64) {
    out.push_str(&format!(
        "[{}] [VIEW] {}: {} = {} ({})\n",
        format_relative(v.at_ms - base),
        v.observer,
        v.subject,
        v.belief,
        v.signal,
    ));
}

fn render_row(out: &mut String, row: &SeqRow, base: i64, doc: &SeqDoc) {
    let ts = format_relative(row.at_ms - base);
    match row.kind {
        RowKind::Lifecycle => {
            // A centred full-width band, stamped with its time at the left.
            let core = format!(" {} ", row.label);
            let stamp = format!("[{ts}] ");
            let room = SEP_WIDTH.saturating_sub(stamp.chars().count() + core.chars().count());
            let left = room / 2;
            let right = room - left;
            out.push('\n');
            out.push_str(&format!(
                "{stamp}{}==={core}==={}\n",
                "=".repeat(left.max(1)),
                "=".repeat(right.max(1)),
            ));
            out.push('\n');
        }
        RowKind::Sip { .. }
        | RowKind::Repl { .. }
        | RowKind::Http { .. }
        | RowKind::Media { .. } => {
            let plane = match row.kind {
                RowKind::Sip { .. } => "SIP ",
                RowKind::Http { .. } => "HTTP",
                RowKind::Repl { .. } => "REPL",
                RowKind::Media { .. } => "RTP ",
                RowKind::Lifecycle => unreachable!(),
            };
            let from = lane_label(doc, &row.from);
            let to = row.to.as_deref().map(|t| lane_label(doc, t)).unwrap_or_else(|| "?".into());
            // The socket tag disambiguates which connection a repl frame rode —
            // so a frame "lost to b2" is legible as a different (defunct) socket
            // than the live one collapsed on the same lane. A media row's label
            // names its stream already.
            let conn = row
                .conn
                .as_deref()
                .filter(|_| !matches!(row.kind, RowKind::Media { .. }))
                .map(|c| format!(" {c}"))
                .unwrap_or_default();
            let undelivered = match plane::media_fate_note(row.kind) {
                Some((mark, words)) => format!("  {mark} [{words}]"),
                None if plane::reached(row.kind) => String::new(),
                None => "  ✗ [LOST IN TRANSIT]".to_string(),
            };
            out.push_str(&format!(
                "[{ts}] [{plane}] {from} -> {to}  {}{conn}{undelivered}\n",
                row.label,
            ));
            if let Some(detail) = row.detail.as_deref().filter(|d| !d.trim().is_empty()) {
                for line in detail.split('\n') {
                    out.push_str(&format!("        {line}\n"));
                }
            }
        }
    }
}

fn count(doc: &SeqDoc, pred: impl Fn(RowKind) -> bool) -> usize {
    doc.rows.iter().filter(|r| pred(r.kind)).count()
}

fn lane_line(doc: &SeqDoc) -> String {
    doc.lanes.iter().map(|l| l.id.as_str()).collect::<Vec<_>>().join(", ")
}

/// Resolve a lane id to its caption, falling back to the id for an unknown lane
/// (a projector may reference a lane it did not declare — render it raw rather
/// than panic).
fn lane_label(doc: &SeqDoc, id: &str) -> String {
    doc.lanes.iter().find(|l| l.id == id).map(|l| l.label.clone()).unwrap_or_else(|| id.to_string())
}
