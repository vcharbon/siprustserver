//! [`sdp_media_equivalent`] over what each level of a description states: its
//! verdict is the one of the definition, each stream written out with the
//! session's values it takes.

use sip_message::{
    direction_of, extract_direction, parse_sdp_body, sdp_media_equivalent, MediaLine, SdpDoc,
};

/// What `media` of `doc` steers media with, every value it takes written out.
fn written_out(doc: &SdpDoc, media: &MediaLine) -> String {
    let name = |a: &str| a.split(':').next().unwrap_or_default().to_string();
    let stated = |attributes: &[String]| -> Vec<String> {
        let kept = attributes.iter().filter(|a| direction_of(a).is_none());
        kept.map(|a| a.trim_end().to_string()).collect()
    };
    let mut attributes = stated(&media.attributes);
    let own: Vec<String> = attributes.iter().map(|a| name(a)).collect();
    attributes.extend(stated(&doc.attributes).into_iter().filter(|a| !own.contains(&name(a))));
    attributes.sort();
    let mut bandwidths =
        if media.bandwidths.is_empty() { &doc.bandwidths } else { &media.bandwidths }.clone();
    bandwidths.sort();
    let connection = media.c_line.as_deref().or(doc.c_line.as_deref()).unwrap_or_default();
    let connection: Vec<&str> = connection.split_whitespace().collect();
    let key = media.key.as_deref().or(doc.key.as_deref());
    let direction = extract_direction(doc, media);
    format!("{connection:?} {bandwidths:?} {key:?} {direction:?} {attributes:?}")
}

/// The lines one level may state, in the order of their fields.
const STATED: [&str; 8] = [
    "",
    "c=IN IP4 192.0.2.1\r\nb=AS:64\r\n",
    "c=IN  IP4 192.0.2.1\r\nb=TIAS:9\r\nb=AS:64\r\na=sendonly\r\n",
    "c=IN IP4 192.0.2.9\r\nk=prompt\r\na=ptime:20\r\n",
    "b=AS:64\r\nb=TIAS:9\r\na=ptime:20\r\na=x:2\r\na=x:1\r\n",
    "k=clear:1\r\na=sendonly\r\na=x:1\r\na=x:2\r\n",
    "a=x:1\r\na=x:1\r\na=x\r\n",
    "a=x:1\r\na=ptime:20 \r\n",
];

/// Every description of one session level and two streams stating the same,
/// each level one of [`STATED`].
fn descriptions() -> Vec<String> {
    let levels = STATED.iter().flat_map(|s| STATED.iter().map(move |m| (s, m)));
    let two = levels.map(|(session, media)| {
        let streams = format!("m=audio 4000 RTP/AVP 0\r\n{media}m=audio 4002 RTP/AVP 0\r\n{media}");
        format!("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n{session}{streams}")
    });
    two.collect()
}

#[test]
fn a_verdict_is_that_of_the_streams_written_out() {
    let descriptions: Vec<(String, Vec<String>)> = descriptions()
        .into_iter()
        .map(|sdp| {
            let doc = parse_sdp_body(sdp.as_bytes()).expect("a description");
            let streams = doc.media.iter().map(|m| written_out(&doc, m)).collect();
            (sdp, streams)
        })
        .collect();
    let mut equivalent = 0;
    for (a, streams_a) in &descriptions {
        for (b, streams_b) in &descriptions {
            let verdict = sdp_media_equivalent(a.as_bytes(), b.as_bytes());
            assert_eq!(verdict, streams_a == streams_b, "{a}\n{b}");
            equivalent += usize::from(verdict);
        }
    }
    assert!(equivalent > descriptions.len(), "some differ in where they state a value alone");
}
