//! The media plane in the HTML diagram: each RTP stream's events are
//! [`RowKind::Media`] arrows, and the rows sharing a `conn` are one stream,
//! drawn as one bar beside its sender's lane from its first row to its last.
//! A doc with no media row gets no marker, no legend entry and no bar.

use crate::{Item, RowKind, SeqDoc};

/// The media plane's colour: the arrows, their arrowhead, the bars.
pub(crate) const MEDIA_COLOR: &str = "#059669";

/// The width of a stream's bar, and the space between two bars of a lane.
const BAR_WIDTH: i64 = 6;
const BAR_SPACING: i64 = 2;

/// How far a bar runs past its first and its last row.
const BAR_OVERHANG: i64 = 6;

/// Whether the doc draws the media plane.
pub(crate) fn has_media(doc: &SeqDoc) -> bool {
    doc.rows.iter().any(|r| matches!(r.kind, RowKind::Media { .. }))
}

/// The arrowhead of the media arrows, `ah-media`; empty without media.
pub(crate) fn marker_def(doc: &SeqDoc) -> String {
    if !has_media(doc) {
        return String::new();
    }
    format!(
        "<marker id=\"ah-media\" markerWidth=\"8\" markerHeight=\"8\" refX=\"7\" refY=\"3\" orient=\"auto\"><path d=\"M0,0 L7,3 L0,6 Z\" fill=\"{MEDIA_COLOR}\"/></marker>"
    )
}

/// The legend entry of the media plane; empty without media.
pub(crate) fn legend(doc: &SeqDoc) -> String {
    if !has_media(doc) {
        return String::new();
    }
    format!(
        "<span><i class=\"swatch\" style=\"border-top-color:{MEDIA_COLOR};border-top-width:6px\"></i>RTP stream</span>\n      "
    )
}

/// One bar per stream of `items`: the media rows of one `conn`, from the
/// height `y_of` gives its first row's ordinal to its last's, beside the
/// sender's lane at `x_of` its id; a lane's later streams stand to the
/// right of its earlier ones. Empty without media.
pub(crate) fn bars(
    items: &[Item<'_>],
    y_of: impl Fn(usize) -> i64,
    x_of: impl Fn(&str) -> Option<i64>,
) -> String {
    let mut streams: Vec<(&str, &str, i64, i64)> = Vec::new();
    for (ord, item) in items.iter().enumerate() {
        let Item::Row(row) = item else { continue };
        let (RowKind::Media { .. }, Some(conn)) = (row.kind, row.conn.as_deref()) else {
            continue;
        };
        let y = y_of(ord);
        match streams.iter_mut().find(|s| s.0 == conn) {
            Some(stream) => stream.3 = y,
            None => streams.push((conn, row.from.as_str(), y, y)),
        }
    }
    let mut out = String::new();
    for (i, (_, from, first, last)) in streams.iter().enumerate() {
        let Some(x) = x_of(from) else { continue };
        let before = streams.iter().take(i).filter(|s| s.1 == *from).count() as i64;
        out.push_str(&format!(
            "<rect class=\"media-bar\" x=\"{}\" y=\"{}\" width=\"{BAR_WIDTH}\" height=\"{}\" rx=\"2\" fill=\"{MEDIA_COLOR}\" opacity=\"0.35\"/>\n",
            x + 4 + before * (BAR_WIDTH + BAR_SPACING),
            first - BAR_OVERHANG,
            last - first + 2 * BAR_OVERHANG,
        ));
    }
    out
}
