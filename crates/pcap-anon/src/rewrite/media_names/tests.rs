use super::*;

fn named_in(line: &str) -> Vec<&str> {
    named(line.as_bytes()).into_iter().map(|r| &line[r]).collect()
}

#[test]
fn each_line_states_what_it_names() {
    for (line, names) in [
        ("a=ssrc:1 cname:al@pc7 ", &["al@pc7"][..]),
        ("a=ssrc:1 msid:desk cam", &["desk", "cam"]),
        ("a=ssrc:1 fmtp:96 by=al@pc7", &["al@pc7"]),
        ("a=ssrc:1 note:al pc7", &["al pc7"]),
        ("a=ssrc:1", &[]),
        ("a=ssrc:15552010123 previous-ssrc:15552010124", &[]),
        ("a=msid:desk", &["desk"]),
        ("a=mid:audio", &[]),
        ("a=mid:pc7.notreal-op.zz", &["pc7.notreal-op.zz"]),
        ("a=group:BUNDLE audio v-15552010123", &["v-15552010123"]),
        ("a=ice-pwd:al@pc7.zz", &[]),
        ("a=ice-pwd:al pc7", &["pc7"]),
        ("a=crypto:1 x inline:y|2^20 KDR=1 UNENCRYPTED_SRTP", &[]),
        ("a=crypto:1 x inline:y al", &["al"]),
        ("k=prompt", &[]),
        ("k=uri:https://pc7/k", &["https://pc7/k"]),
        ("c=IN IP4 pc7/127", &["pc7/127"]),
        ("c=IN IP4 192.0.2.1/127", &[]),
        ("c=IN IP4 pc7-192.0.2.1", &["pc7-192.0.2.1"]),
        ("c=IN IP6 2001:db8::a0", &[]),
        ("o=al b 1 1 IN IP4 pc7", &["pc7"]),
        ("a=candidate:1 1 UDP 1 pc7 9 typ relay raddr pc8 rport 9", &["pc7", "pc8"]),
        ("a=candidate:1 1 UDP 1 192.0.2.7 9 typ host", &[]),
        ("a=remote-candidates:1 pc7 9 2 192.0.2.7 9", &["pc7"]),
        ("a=rtcp:9 IN IP4 pc7", &["pc7"]),
        ("a=rtcp:9", &[]),
        (" a=ssrc:1 cname:al@pc7", &["a=ssrc:1 cname:al@pc7"]),
        ("m=audio 4000 RTP/AVP 0", &[]),
    ] {
        assert_eq!(named_in(line), names, "{line}");
    }
}

#[test]
fn a_format_names_what_no_codec_registers() {
    for (value, names) in [
        ("", &[][..]),
        (" 0-15,66,192-193", &[]),
        (" 0-15;by=al pc7;x=16000", &["al pc7"]),
        (" annexb=no by=al", &["al"]),
        (" mode-set = 0 by = al", &["al"]),
        (" CIF=1 QCIF=2 MaxBR=327680", &[]),
        (" sprop-parameter-sets=Z0IA, aM48gA==;n=15552010123", &["15552010123"]),
        (" config = 15552010123; annexb", &[]),
        (" al", &["al"]),
        (" 15552010123", &["15552010123"]),
        (" n=%2B1-555-201-0123", &["%2B1-555-201-0123"]),
        (" x=1;by=al;config=pc7", &["al"]),
        (" x=on;y=a;z=5,5,5,5,5,5", &[]),
    ] {
        let line = format!("a=fmtp:15552010124{value}");
        assert_eq!(named_in(&line), names, "{line}");
        for at in 0..line.len() {
            let stated = named(line.as_bytes()).iter().any(|name| name.contains(&at));
            assert_eq!(names_at(line.as_bytes(), at), stated, "{line} at {at}");
        }
    }
}

#[test]
fn a_key_ends_where_its_attribute_does() {
    for (line, key) in [
        ("k=prompt", Some("k=prompt")),
        ("k=clear:x y", Some("k=clear:x")),
        ("a=CRYPTO:1 x inline:y z", Some("a=CRYPTO:1 x inline:y")),
        ("a=fingerprint:sha-256 0A:1B al", Some("a=fingerprint:sha-256 0A:1B")),
        ("a=ice-ufrag:x y", Some("a=ice-ufrag:x")),
        ("k=uri:https://pc7.notreal-op.zz/k", None),
        ("a=ice-options:trickle", None),
        ("c=x", None),
    ] {
        assert_eq!(key_end(line.as_bytes()).map(|end| &line[..end]), key, "{line}");
    }
}

#[test]
fn a_number_is_read_as_it_is_written() {
    for (value, written) in [
        ("+15552010123", &["15552010123"][..]),
        ("%2B1-555-201-0123", &["1-555-201-0123"]),
        ("+1 (555) 201 0123", &["1 (555) 201 0123"]),
        ("5553@pc7", &["5553"]),
        ("sip:5553", &["5553"]),
        ("tel:+5553", &["5553"]),
        ("5553", &[]),
        ("192.0.2.77", &[]),
        ("12345@192.0.2.9:5060", &["12345"]),
        ("3f2a-1111-4222-8333-94b", &[]),
        ("15552010123,15552010124", &["15552010123", "15552010124"]),
    ] {
        let read: Vec<String> = numbers(value.as_bytes()).into_iter().map(|n| n.written).collect();
        assert_eq!(read, written, "{value}");
    }
}
