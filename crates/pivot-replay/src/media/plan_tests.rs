use super::*;

use pivot_schema::media::StreamPayload;

/// The authored alice-calls-bob with a stream each way, and what the
/// capture would show the system sending each.
fn document() -> PivotV3 {
    let text = include_str!("../../tests/fixtures/cells/alice-calls-bob-with-media/scenario.json");
    PivotV3::from_json(text).expect("the fixture reads")
}

fn streams(document: &mut PivotV3) -> &mut Vec<MediaStream> {
    &mut document.media.as_mut().expect("the fixture has media").streams
}

#[test]
fn each_leg_plays_its_actor_s_streams_and_keeps_the_system_s_as_its_reference() {
    let plans = legs(&document());
    let shape: Vec<(&str, Vec<usize>, Reference)> = plans
        .iter()
        .map(|p| (p.leg.as_str(), p.plays.iter().map(|s| s.index).collect(), p.reference))
        .collect();
    assert_eq!(
        shape,
        [
            ("A", vec![0], Reference { streams: 1, packets: 30 }),
            ("B", vec![1], Reference { streams: 1, packets: 30 }),
        ]
    );
    assert!(plans.iter().all(|p| p.unplayed.is_empty()));
    assert_eq!((plans[0].codec(), plans[0].ptime_ms()), (Codec::Pcmu, 20));
}

#[test]
fn a_stream_the_player_cannot_encode_is_not_played_and_says_why() {
    let mut document = document();
    streams(&mut document)[0].payload_types[0].pt = 18;
    streams(&mut document)[1].payload_types.push(StreamPayload {
        pt: 8,
        packets: 1,
        from_us: 380_000,
        until_us: 380_000,
    });
    let plans = legs(&document);
    assert!(plans.iter().all(|p| p.plays.is_empty()));
    let why: Vec<(usize, &str)> =
        plans.iter().flat_map(|p| &p.unplayed).map(|u| (u.index, u.why.as_str())).collect();
    assert_eq!(
        why,
        [
            (0, "payload type 18 is not G.711: the player encodes PCMU and PCMA alone"),
            (1, "it changed payload type (0 then 8): the player plays one per stream"),
        ]
    );
}

#[test]
fn a_leg_no_stream_names_gets_an_endpoint_that_listens() {
    let mut document = document();
    streams(&mut document).retain(|s| s.leg == "A");
    let plans = legs(&document);
    assert_eq!(plans.iter().map(|p| p.leg.as_str()).collect::<Vec<_>>(), ["A", "B"]);
    let listener = &plans[1];
    assert!(listener.plays.is_empty() && listener.unplayed.is_empty());
    assert_eq!((listener.codec(), listener.ptime_ms()), (Codec::Pcmu, DEFAULT_PTIME_MS));
}

#[test]
fn the_packet_time_is_the_timestamp_step_else_the_median_interval_else_the_default() {
    let mut document = document();
    let shaped = |document: &PivotV3| legs(document)[0].ptime_ms();
    streams(&mut document)[0].timestamp_step = Some(240);
    assert_eq!(shaped(&document), 30);
    streams(&mut document)[0].timestamp_step = None;
    streams(&mut document)[0].interval_us_p50 = Some(19_400);
    assert_eq!(shaped(&document), 19);
    streams(&mut document)[0].interval_us_p50 = None;
    assert_eq!(shaped(&document), DEFAULT_PTIME_MS);
    streams(&mut document)[0].payload_types[0].pt = 8;
    assert_eq!(legs(&document)[0].codec(), Codec::Pcma);
}
