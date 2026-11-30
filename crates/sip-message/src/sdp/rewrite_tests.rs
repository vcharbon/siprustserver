use super::rewrite_connection_and_ports;

/// The grammar contract: only `c=IN IP4` addresses and active `m=` ports
/// move; the `o=` line's address, attributes, pair counts, format lists and
/// the mixed line endings all ride byte-for-byte.
#[test]
fn only_the_named_fields_move_and_every_other_byte_rides() {
    let sdp = "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\nc=IN IP4 1.2.3.4\r\n\
                   m=audio 5000/2 RTP/AVP 8 101 0\r\na=rtpmap:101 telephone-event/8000\n\
                   m=image 5008 udptl t38\r\n";
    let mut booked = vec![];
    let out = rewrite_connection_and_ports(sdp, Some("127.0.0.9"), |pairs| {
        booked.push(pairs);
        Some(41000 + 10 * booked.len() as u16)
    });
    assert_eq!(
        out,
        "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\nc=IN IP4 127.0.0.9\r\n\
             m=audio 41010/2 RTP/AVP 8 101 0\r\na=rtpmap:101 telephone-event/8000\n\
             m=image 41020 udptl t38\r\n"
    );
    assert_eq!(booked, [2, 1], "each active line offers its own pair count");
}

/// A port-0 stream is never offered for booking (RFC 3264 §5.1), a `None`
/// booking leaves its line as stored, and no address means no `c=` rewrite.
#[test]
fn rejected_streams_and_declined_bookings_ride_verbatim() {
    let sdp = "c=IN IP4 1.2.3.4\r\nm=audio 0 RTP/AVP 8\r\nm=image 6000 udptl t38\r\n";
    let mut offers = 0;
    let out = rewrite_connection_and_ports(sdp, None, |_| {
        offers += 1;
        None
    });
    assert_eq!(out, sdp);
    assert_eq!(offers, 1, "only the live stream was offered");
}

/// A media section's explicit RTCP address (RFC 3605 §2.1) follows its
/// rebooked RTP port: one above it, at the rewritten address where it names
/// one; a section whose port was not rebooked keeps its own as stored, and
/// an RTCP address naming no IPv4 one, as a `c=` line naming none, rides
/// verbatim.
#[test]
fn an_explicit_rtcp_address_follows_its_section_s_rebooked_port_and_address() {
    let sdp = "c=IN IP4 192.0.2.10\r\n\
               m=audio 49170 RTP/AVP 0\r\na=rtcp:53020 IN IP4 192.0.2.11\r\n\
               m=audio 49180 RTP/AVP 0\r\na=rtcp:53022\r\n\
               m=audio 49190 RTP/AVP 0\r\na=rtcp:53024 IN IP4 192.0.2.12\r\n\
               m=audio 49200 RTP/AVP 0\r\na=rtcp:53026 IN IP6 2001:db8::1\r\n";
    let mut booked = 0u16;
    let out = rewrite_connection_and_ports(sdp, Some("127.0.0.9"), |_| {
        booked += 1;
        (booked != 3).then_some(40_000 + 2 * booked)
    });
    assert_eq!(
        out,
        "c=IN IP4 127.0.0.9\r\n\
         m=audio 40002 RTP/AVP 0\r\na=rtcp:40003 IN IP4 127.0.0.9\r\n\
         m=audio 40004 RTP/AVP 0\r\na=rtcp:40005\r\n\
         m=audio 49190 RTP/AVP 0\r\na=rtcp:53024 IN IP4 192.0.2.12\r\n\
         m=audio 40008 RTP/AVP 0\r\na=rtcp:53026 IN IP6 2001:db8::1\r\n"
    );
}

/// A line the m= grammar does not fit is not guessed at: the port field is
/// `port ["/" integer]` (RFC 8866 §9), as the document reader reads it.
#[test]
fn an_unparsable_media_line_rides_verbatim() {
    let sdp =
        "m=audio\r\nm=audio five RTP/AVP 0\r\nm=audio +5 RTP/AVP 0\r\nm=audio 5/0 RTP/AVP 0\r\n";
    let out = rewrite_connection_and_ports(sdp, None, |_| Some(41000));
    assert_eq!(out, sdp);
}
