use super::*;

fn only(words: &[&str]) -> Result<Only, String> {
    Only::parse(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>())
}

/// A draw reads as its smallest parts, each once; a plain offer is no part,
/// and what no word names stands as what holds it.
#[test]
fn a_draw_reads_as_the_parts_that_can_be_kept_alone() {
    let draw = "by=caller early=info then=bye win=sole 1xx=reliable end=caller-bye talk=short \
                xfer=none | Wrap | generated_cell jitter<600ms hdr:emoji from-dn:path \
                addr:P-Asserted-Identity:markup/sql name:To=t head:fold+tight \
                decor(alice):X-Fuzz-Percent,X-Fuzz-Long|none \
                decor(bob):X-Fuzz-Lws|fold+cseq-tab|reason info-hdr:astral info(alice):empty \
                contact(bob):>expires tel:ruri offer:invite frame(bob):alt-text \
                lost-message:2xx@caller";
    let parts = "jitter hdr:emoji from-dn addr:P-Asserted-Identity name:To head:fold head:tight \
                 decor(alice):X-Fuzz-Percent decor(alice):X-Fuzz-Long decor(bob):X-Fuzz-Lws \
                 decor(bob):fold decor(bob):cseq-tab decor(bob):reason info(alice) contact(bob) \
                 tel:ruri frame(bob) lost-message:2xx";
    assert_eq!(pieces(draw).join(" "), parts);
    assert_eq!(pieces("offer:delayed decor(bob):X-Fz-!|fold"), ["offer:delayed", "decor(bob)"]);
    assert_eq!(pieces("text:X-Topic:markup jitter<50ms"), ["payload", "jitter"]);
}

#[test]
fn a_piece_is_told_with_the_value_drawn() {
    let draw = "1xx=reliable | Wrap | generated_cell jitter<600ms decor(bob):|cseq-tab \
                contact(bob):>expires stray-late(alice):BYE@ended-dialog+45s \
                lost-message:cancel@bob:unsent";
    let pieces = [
        "jitter",
        "decor(bob):cseq-tab",
        "contact(bob)",
        "stray-late",
        "1xx=reliable",
        "lost-message:cancel",
    ];
    let told = pieces.map(|piece| as_drawn(piece, draw));
    let expected = [
        "jitter<600ms",
        "decor(bob):cseq-tab",
        "contact(bob):>expires",
        "stray-late(alice):BYE@ended-dialog+45s",
        "1xx=reliable",
        "lost-message:cancel@bob:unsent",
    ];
    assert_eq!(told, expected);
}

/// A delayed offer is told with the body its INVITE carries, an INFO with the
/// headers drawn on it and not those of the other party's, an audio change whole.
#[test]
fn a_piece_is_told_with_all_it_still_sends() {
    let draw = "1xx=plain | audio bob:loss(9%,3 in a row)@0ms alice:late(20ms,jitter 0ms)@0ms | \
                Wrap | generated_cell info-lang info(alice):empty info-hdr:emoji info-require \
                info(bob):415-coding offer:delayed-body-isup";
    let told = ["offer:delayed", "info(bob)", "info(alice)", "loss"].map(|p| as_drawn(p, draw));
    let expected = [
        "offer:delayed-body-isup",
        "info-hdr:emoji info-require info(bob):415-coding",
        "info-lang info(alice):empty",
        "bob:loss(9%,3 in a row)@0ms",
    ];
    assert_eq!(told, expected);
}

#[test]
fn a_word_no_draw_prints_is_refused() {
    for word in ["dance", "decor(carol)", "decor(bob):dance", "hdr:dance", "offer:invite", ""] {
        let refused = only(&[word]).unwrap_err();
        assert!(refused.starts_with(&format!("{word:?} is no word of a draw: ")), "{refused}");
    }
    assert!(only(&["none", "jitter"]).is_err(), "none stands alone");
}

/// A piece keeps itself and draws its dimension; a dimension keeps its pieces.
#[test]
fn a_word_keeps_what_it_names_and_no_more() {
    let kept = only(&["decor(bob):cseq-tab", "payload"]).unwrap();
    let drawn = TABLE.iter().filter(|row| kept.draws(row.dim)).map(|row| row.word);
    assert_eq!(drawn.collect::<Vec<_>>(), ["payload", "decor"]);
    assert!(kept.keeps("decor(bob):cseq-tab") && kept.keeps("hdr:emoji"));
    assert!(!kept.keeps("decor(bob):fold") && !kept.keeps("decor(alice):cseq-tab"));
    assert!(!kept.keeps("jitter<50ms"));
    let (all, none) = (only(&[]).unwrap(), only(&["none"]).unwrap());
    assert!(all.keeps("jitter<50ms") && all.draws(Dim::Jitter));
    assert!(!none.keeps("jitter<50ms") && !none.draws(Dim::Jitter));
}
