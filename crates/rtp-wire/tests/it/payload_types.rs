//! The clock of a static payload type, against the tables of RFC 3551 §6.

use rtp_wire::PayloadType;

#[test]
fn a_static_type_has_the_clock_of_its_table_and_every_other_has_none() {
    let assigned = [
        (0, 8_000),
        (3, 8_000),
        (4, 8_000),
        (5, 8_000),
        (6, 16_000),
        (7, 8_000),
        (8, 8_000),
        (9, 8_000),
        (10, 44_100),
        (11, 44_100),
        (12, 8_000),
        (13, 8_000),
        (14, 90_000),
        (15, 8_000),
        (16, 11_025),
        (17, 22_050),
        (18, 8_000),
        (25, 90_000),
        (26, 90_000),
        (28, 90_000),
        (31, 90_000),
        (32, 90_000),
        (33, 90_000),
        (34, 90_000),
    ];
    for value in 0..=127 {
        let rate = PayloadType::new(value).unwrap().static_clock_rate();
        let of_table = assigned.iter().find(|(of, _)| *of == value).map(|(_, rate)| *rate);
        assert_eq!(rate, of_table, "payload type {value}");
    }
}
