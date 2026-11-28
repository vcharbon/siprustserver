//! RTP streams on the unified timeline: each stream event a media row from
//! the sender's lane to the taker's, between the SIP rows by its global
//! `seq`; the rows of one stream joined by one bar in the HTML; the plane
//! counted and named only where the doc has it, and absent from the
//! normalized doc.

use seq_report::{
    normalize, render_global_txt, render_html, render_svg, role_map_from_lanes, Lane, LaneKind,
    MediaFate, RowKind, SeqDoc, SeqRow,
};

fn row(seq: u64, from: &str, to: &str, label: &str, conn: Option<&str>, kind: RowKind) -> SeqRow {
    SeqRow {
        at_ms: seq as i64 * 20,
        seq,
        from: from.into(),
        to: Some(to.into()),
        label: label.into(),
        detail: None,
        conn: conn.map(Into::into),
        kind,
    }
}

fn media(seq: u64, from: &str, to: &str, label: &str, stream: &str) -> SeqRow {
    row(seq, from, to, label, Some(stream), RowKind::Media { fate: MediaFate::Delivered })
}

/// [`media`] of a packet of `fate`.
fn media_of(fate: MediaFate, seq: u64, from: &str, to: &str, label: &str, stream: &str) -> SeqRow {
    SeqRow { kind: RowKind::Media { fate }, ..media(seq, from, to, label, stream) }
}

/// An answered call whose media runs alice → relay → bob, the relay's
/// stream to bob changing SSRC halfway; the stop of alice's stream lost,
/// that of the relay's first stream refused, that of its second of no
/// fate seen.
fn doc() -> SeqDoc {
    let sip = RowKind::Sip { delivered: true };
    let lost_stop = media_of(MediaFate::Lost, 9, "alice", "relay", "RTP 0x1 stop · 4 packets", "a");
    let refused_stop =
        media_of(MediaFate::Refused, 5, "relay", "bob", "RTP 0x1 stop · 2 packets", "b");
    let unseen_stop =
        media_of(MediaFate::InFlight, 8, "relay", "bob", "RTP 0x2 stop · 2 packets", "c");
    SeqDoc {
        title: "media".into(),
        description: None,
        passed: true,
        lanes: vec![
            Lane::new("alice", "alice (192.0.2.10:49170)", LaneKind::Ua),
            Lane::new("relay", "203.0.113.1:30000", LaneKind::Sut),
            Lane::new("bob", "bob (198.51.100.20:5004)", LaneKind::Ua),
        ],
        rows: vec![
            row(1, "alice", "bob", "INVITE sip:bob@x", None, sip),
            media(2, "alice", "relay", "RTP 0x1 start PT 0", "a"),
            media(3, "relay", "bob", "RTP 0x1 start PT 0", "b"),
            row(4, "bob", "alice", "200 OK", None, sip),
            refused_stop,
            media(6, "relay", "bob", "RTP 0x2 start PT 0", "c"),
            media(7, "relay", "bob", "RTP 0x2 SSRC change from 0x1", "c"),
            unseen_stop,
            lost_stop,
            row(10, "alice", "bob", "BYE sip:bob@x", None, sip),
        ],
        anomalies: Vec::new(),
        views: Vec::new(),
        epoch_base_ms: None,
    }
}

/// The `(y, height)` of each `media-bar` rect in `svg`, in drawing order.
fn bars(svg: &str) -> Vec<(i64, i64)> {
    let attr = |rect: &str, name: &str| -> i64 {
        let start = rect.find(&format!(" {name}=\"")).unwrap() + name.len() + 3;
        rect[start..].split('"').next().unwrap().parse().unwrap()
    };
    svg.split("<rect class=\"media-bar\"")
        .skip(1)
        .map(|rect| (attr(rect, "y"), attr(rect, "height")))
        .collect()
}

#[test]
fn the_text_tags_each_stream_event_in_its_place_and_counts_the_plane() {
    let text = render_global_txt(&doc());
    assert!(text.contains("Rows: 10  (sip=3, repl=0, lifecycle=0, media=7)"), "{text}");
    assert!(text.contains("· [RTP ] stream event"), "{text}");
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("] [")).collect();
    let tags: Vec<&str> = lines.iter().map(|l| l.split("] [").nth(1).unwrap()).collect();
    assert_eq!(tags.len(), 10, "{lines:#?}");
    assert!(
        tags[1].starts_with("RTP ] alice (192.0.2.10:49170) -> 203.0.113.1:30000  RTP 0x1 start")
    );
    assert!(tags[3].starts_with("SIP ] bob"), "{lines:#?}");
    assert!(lines[8].ends_with("RTP 0x1 stop · 4 packets  ✗ [LOST IN TRANSIT]"), "{}", lines[8]);
    assert!(lines[4].ends_with("RTP 0x1 stop · 2 packets  ✗ [REFUSED]"), "{}", lines[4]);
    assert!(lines[7].ends_with("RTP 0x2 stop · 2 packets  ? [NO FATE SEEN]"), "{}", lines[7]);
    assert!(lines[2].ends_with("RTP 0x1 start PT 0"), "a delivered packet is not tagged");
}

#[test]
fn a_doc_of_no_seen_fate_as_a_capture_reads_tags_no_media_row_lost() {
    let mut doc = doc();
    for r in doc.rows.iter_mut().filter(|r| matches!(r.kind, RowKind::Media { .. })) {
        r.kind = RowKind::Media { fate: MediaFate::InFlight };
    }
    let (text, svg) = (render_global_txt(&doc), render_svg(&doc));
    assert!(!text.contains("LOST IN TRANSIT") && !text.contains("REFUSED"), "{text}");
    assert_eq!(text.matches("? [NO FATE SEEN]").count(), 7, "{text}");
    assert_eq!(svg.matches("marker-end=\"url(#ah-media)\"").count(), 7, "every arrow whole");
}

#[test]
fn each_stream_is_one_bar_from_its_first_row_to_its_last_beside_its_sender() {
    let svg = render_svg(&doc());
    let row_gap = 46;
    let span =
        |first: i64, last: i64| (70 + first * row_gap + 23 - 6, (last - first) * row_gap + 12);
    assert_eq!(bars(&svg), [span(1, 8), span(2, 4), span(5, 7)]);
    let xs: Vec<&str> = svg
        .split("<rect class=\"media-bar\" x=\"")
        .skip(1)
        .map(|r| r.split('"').next().unwrap())
        .collect();
    assert_eq!(xs, ["94", "244", "252"], "alice's bar, then the relay's two side by side");
    assert!(svg.contains("marker-end=\"url(#ah-media)\""));
    assert!(svg.contains("<marker id=\"ah-media\""));
}

#[test]
fn the_html_names_the_plane_and_each_fate_but_delivery() {
    let html = render_html(&doc());
    assert!(html.contains("RTP stream</span>"));
    assert!(html.contains("<b>[MEDIA] RTP 0x1 stop · 4 packets</b>"));
    for note in ["✗ LOST IN TRANSIT", "✗ REFUSED", "? NO FATE SEEN"] {
        assert_eq!(html.matches(note).count(), 1, "{note}");
    }
}

#[test]
fn a_doc_with_no_media_row_names_no_media() {
    let mut doc = doc();
    doc.rows.retain(|r| !matches!(r.kind, RowKind::Media { .. }));
    let (text, html) = (render_global_txt(&doc), render_html(&doc));
    assert!(text.contains("Rows: 3  (sip=3, repl=0, lifecycle=0)\n"), "{text}");
    assert!(!text.contains("[RTP ]"));
    for absent in ["media-bar", "ah-media", "RTP stream"] {
        assert!(!html.contains(absent), "{absent}");
    }
}

#[test]
fn the_normalized_doc_drops_the_media_rows_and_the_lanes_only_they_use() {
    let doc = doc();
    let normalized = normalize(&doc, &role_map_from_lanes(&doc.lanes));
    let labels: Vec<&str> = normalized.rows.iter().map(|r| r.label.as_str()).collect();
    assert_eq!(labels, ["INVITE", "200", "BYE"]);
    let lanes: Vec<&str> = normalized.lanes.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(lanes, ["alice", "bob"]);
}

/// The shape `ts/contracts` decodes a media row by.
#[test]
fn a_media_row_kind_serializes_as_media_with_its_fate() {
    let json = |fate| serde_json::to_string(&RowKind::Media { fate }).unwrap();
    assert_eq!(json(MediaFate::Delivered), r#"{"media":{"fate":"delivered"}}"#);
    assert_eq!(json(MediaFate::Lost), r#"{"media":{"fate":"lost"}}"#);
    assert_eq!(json(MediaFate::Refused), r#"{"media":{"fate":"refused"}}"#);
    assert_eq!(json(MediaFate::InFlight), r#"{"media":{"fate":"inFlight"}}"#);
}
