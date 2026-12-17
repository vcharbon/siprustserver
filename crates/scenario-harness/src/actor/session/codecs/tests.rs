use super::{applied, CodecChange, Codecs};

const OWN: &str = "v=0\r\no=bob 7 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0 96\r\na=rtpmap:96 opus/48000/2\r\na=fmtp:96 useinbandfec=1\r\na=sendrecv\r\nm=video 20010 RTP/AVP 31\r\na=rtpmap:31 H261/90000\r\n";

#[test]
fn the_wide_list_replaces_the_first_audio_streams_formats_and_their_maps() {
    let wide = applied(OWN, Codecs::Wide { te: 101 });
    assert!(
        wide.contains(
            "m=audio 20000 RTP/AVP 0 8 101\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
        ),
        "{wide}"
    );
    assert!(!wide.contains("opus"), "{wide}");
    assert!(wide.ends_with("m=video 20010 RTP/AVP 31\r\na=rtpmap:31 H261/90000\r\n"), "{wide}");
}

#[test]
fn a_narrowed_list_is_pcmu_alone() {
    let narrow = applied(&applied(OWN, Codecs::Wide { te: 97 }), Codecs::Narrow);
    assert!(narrow.contains("m=audio 20000 RTP/AVP 0\r\na=sendrecv\r\n"), "{narrow}");
    assert!(!narrow.contains("telephone-event"), "{narrow}");
}

#[test]
fn a_trimmed_list_drops_telephone_event_and_keeps_both_voice_codecs() {
    let wide = Codecs::Wide { te: 101 };
    let trimmed = wide.changed(CodecChange::Trim, wide);
    assert_eq!(trimmed, Codecs::Voice);
    let sdp = applied(&applied(OWN, wide), trimmed);
    assert!(sdp.contains("m=audio 20000 RTP/AVP 0 8\r\na=sendrecv\r\n"), "{sdp}");
    assert!(!sdp.contains("telephone-event"), "{sdp}");
}

#[test]
fn the_party_s_own_codecs_are_its_description_as_written() {
    assert_eq!(applied(OWN, Codecs::Own), OWN);
}

#[test]
fn a_renumber_moves_telephone_event_between_its_two_payload_types_and_restore_goes_back() {
    let initial = Codecs::Wide { te: 101 };
    let moved = initial.changed(CodecChange::Renumber, initial);
    assert_eq!(moved, Codecs::Wide { te: 97 });
    assert_eq!(moved.changed(CodecChange::Renumber, initial), initial);
    assert_eq!(Codecs::Own.changed(CodecChange::Renumber, Codecs::Own), Codecs::Wide { te: 97 });
    assert_eq!(moved.changed(CodecChange::Restore, Codecs::Own), Codecs::Own);
    assert_eq!(moved.changed(CodecChange::Narrow, initial), Codecs::Narrow);
}
