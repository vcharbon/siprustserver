use super::*;

fn entry(pattern: &str, authority: Option<&str>, peer: Option<&str>) -> PeerEntry {
    PeerEntry {
        pattern: pattern.to_string(),
        authority: authority.map(str::to_string),
        peer: peer.map(|peer| PeerName::new(peer).expect("a peer name")),
    }
}

fn labels(authorities: &[&str]) -> Vec<Arc<str>> {
    authorities.iter().map(|label| Arc::from(*label)).collect()
}

/// The peer `entries` give a certificate that states `names` and that
/// `authorities` vouch for.
fn named(entries: &[PeerEntry], names: &[&str], authorities: &[&str]) -> Option<String> {
    let certificate = PeerCertificate {
        authorities: labels(authorities),
        names: names.iter().map(|name| name.to_string()).collect(),
        issuer: Vec::new(),
        serial: Vec::new(),
        fingerprint: [0; 32],
    };
    let from = SocketAddr::from(([192, 0, 2, 7], 5061));
    NamedPeers::new(entries.to_vec()).name(&certificate, from).map(|peer| peer.to_string())
}

fn refusal(entries: &[PeerEntry], authorities: &[&str]) -> Option<String> {
    NamedPeers::new(entries.to_vec()).check(&labels(authorities)).err()
}

#[test]
fn a_star_stands_for_one_whole_label() {
    let boxes = [entry("*.Boxes.example", None, None)];
    assert_eq!(
        named(&boxes, &["box42.boxes.example"], &["ca"]).as_deref(),
        Some("box42.boxes.example")
    );
    for other in [
        "boxes.example",
        "a.b.boxes.example",
        "boxes.example.evil.example",
        "evilboxes.example",
        "x.evilboxes.example",
        "*.boxes.example",
        ".boxes.example",
        "box42.boxes.example.",
    ] {
        assert_eq!(named(&boxes, &[other], &["ca"]), None, "{other}");
    }
    assert_eq!(named(&boxes, &[], &["ca"]), None, "no name, no peer");
}

/// A customer's authority may issue any name: only the entries under its own
/// label count.
#[test]
fn an_authority_names_none_of_anothers_peers() {
    let entries = [
        entry("*.a.example", Some("ca-a"), None),
        entry("sip.b.example", Some("ca-b"), Some("trunk-b")),
    ];
    assert_eq!(refusal(&entries, &["ca-a", "ca-b"]), None);
    assert_eq!(named(&entries, &["sip.b.example"], &["ca-b"]).as_deref(), Some("trunk-b"));
    assert_eq!(named(&entries, &["sip.b.example"], &["ca-a"]), None);
    assert_eq!(named(&entries, &["x.a.example"], &["ca-b"]), None);
    assert_eq!(
        named(&entries, &["x.a.example"], &["ca-b", "ca-a"]).as_deref(),
        Some("x.a.example")
    );
}

#[test]
fn a_certificate_of_two_peers_is_neither() {
    let boxes = [entry("*.boxes.example", None, None)];
    assert_eq!(named(&boxes, &["a.boxes.example", "b.boxes.example"], &["ca"]), None);
    let one = [entry("*.carrier.example", None, Some("carrier"))];
    let names = ["sip1.carrier.example", "sip2.carrier.example", "www.other.example"];
    assert_eq!(named(&one, &names, &["ca"]).as_deref(), Some("carrier"));
}

#[test]
fn the_entry_of_a_whole_name_comes_before_a_star() {
    let entries =
        [entry("*.boxes.example", None, None), entry("gold.boxes.example", None, Some("gold"))];
    assert_eq!(named(&entries, &["gold.boxes.example"], &["ca"]).as_deref(), Some("gold"));
}

#[test]
fn a_certificate_for_any_name_is_a_peer_only_by_that_very_entry() {
    let unnamed = [entry("*.carrier.example", None, None)];
    assert_eq!(named(&unnamed, &["*.carrier.example"], &["ca"]), None, "`*` names no peer");
    let whole = [entry("sip.carrier.example", None, None)];
    assert_eq!(named(&whole, &["*.carrier.example"], &["ca"]), None);
    let stated = [entry("*.carrier.example", None, Some("carrier"))];
    assert_eq!(named(&stated, &["*.carrier.example"], &["ca"]).as_deref(), Some("carrier"));
}

#[test]
fn a_list_that_could_mistake_a_peer_is_refused() {
    for bad in ["", "*", "*.", "a*.example", "*.*.example", "a b.example", "box.*", "a.example."] {
        let why = refusal(&[entry(bad, None, None)], &["ca"]);
        assert!(why.is_some_and(|why| why.contains("neither a name")), "{bad:?}");
    }
    let two = ["ca-a", "ca-b"];
    let refused = |entries: &[PeerEntry]| refusal(entries, &two).expect("refused");
    assert!(refused(&[entry("a.example", None, None)]).contains("states no authority"));
    assert!(refused(&[entry("a.example", Some("ca-c"), None)]).contains("not trusted here"));
    let twice = entry("a.example", Some("ca-a"), None);
    let again = PeerEntry { peer: PeerName::new("other").ok(), ..twice.clone() };
    assert!(refused(&[twice, again]).contains("stated twice"));
    let mistaken = [
        [entry("*.a.example", Some("ca-a"), None), entry("x.a.example", Some("ca-b"), None)],
        [
            entry("*.a.example", Some("ca-a"), None),
            entry("z.b.example", Some("ca-b"), Some("x.a.example")),
        ],
        [
            entry("a.example", Some("ca-a"), Some("trunk")),
            entry("b.example", Some("ca-b"), Some("trunk")),
        ],
        [entry("*.a.example", Some("ca-a"), None), entry("*.a.example", Some("ca-b"), None)],
    ];
    for entries in mistaken {
        assert!(refused(&entries).contains("could be named by"), "{entries:?}");
    }
}
