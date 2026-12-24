use std::time::Duration;

use sip_tls_testkit::{Holder, Purpose as Stated, TestAuthority, NOW};

use super::*;

fn trusted(label: &str, authority: &TestAuthority) -> Authority {
    Authority::new(label, vec![authority.certificate()]).expect("reads")
}

/// Asking an authority costs a search of the chain, which a stranger pays
/// nothing for.
#[test]
fn an_authority_no_certificate_shown_names_is_not_asked() {
    let (one, other) = (TestAuthority::new("one"), TestAuthority::new("other"));
    let trusted = [trusted("one", &one), trusted("other", &other)];
    let asked = |shown: &sip_tls_testkit::Issued| {
        let (first, others) = shown.chain.split_first().expect("a chain");
        let shown = Shown::read(first, others).expect("reads");
        shown.named(&trusted).map(|a| a.label().to_string()).collect::<Vec<_>>()
    };
    let holder = Holder::of(&["a.boxes.example"]);
    assert_eq!(asked(&one.issue(&holder)), ["one"]);
    assert_eq!(asked(&other.subordinate("region").issue(&holder)), ["other"]);
    let stranger = TestAuthority::new("stranger");
    assert!(asked(&stranger.subordinate("region").issue(&holder)).is_empty());
}

/// The verdict on the chain of a server is the same after the handshake as in
/// it, where the TLS library's own verifier gives it.
#[test]
fn a_certificate_for_clients_alone_is_no_servers() {
    let authority = TestAuthority::new("one");
    let trusted = [trusted("one", &authority)];
    let judging = |purpose| Judging {
        algorithms: crate::crypto::provider().signature_verification_algorithms,
        purpose,
        revocation: None,
        unknown_accepted: false,
    };
    let now = UnixTime::since_unix_epoch(Duration::from_secs(NOW.unsigned_abs()));
    let holder = Holder { purposes: vec![Stated::ClientAuth], ..Holder::of(&["a.example"]) };
    let issued = authority.issue(&holder);
    let (first, others) = issued.chain.split_first().expect("a chain");
    let shown = Shown::read(first, others).expect("reads");
    let verdict = |purpose| judging(purpose).vouching(&trusted, &shown, now, Asked::Whether);
    assert_eq!(verdict(Purpose::Server), Err(Insecure::Untrusted));
    assert!(verdict(Purpose::Peer(KeyUse::Authentication)).is_ok());
}

/// Fails for one authority.
struct Failing(&'static str);

impl RevocationCheck for Failing {
    fn check(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }

    fn status(&self, path: &revocation::VerifiedPath<'_>, _: UnixTime) -> Revocation {
        assert_ne!(path.authority, self.0, "a fault of the check");
        Revocation::Clear
    }

    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        tokio::sync::watch::channel(0).1
    }
}

/// An open connection is to be asked about again, whoever else vouches for it. A
/// new one has the sound path.
#[test]
fn a_check_that_fails_for_one_authority_is_told_of_an_open_connection() {
    let (one, other) = (TestAuthority::new("one"), TestAuthority::new("other"));
    let trusted = [trusted("one", &one), trusted("other", &other)];
    let region = one.subordinate("region");
    let mut chain = region.issue(&Holder::of(&["a.boxes.example"])).chain;
    chain.push(region.also_under(&other, "region"));
    let (first, others) = chain.split_first().expect("a chain");
    let shown = Shown::read(first, others).expect("reads");
    let now = UnixTime::since_unix_epoch(Duration::from_secs(NOW.unsigned_abs()));
    for (failing, sound) in [("one", "other"), ("other", "one")] {
        let judging = Judging {
            algorithms: crate::crypto::provider().signature_verification_algorithms,
            purpose: Purpose::Peer(KeyUse::Any),
            revocation: Some(Arc::new(Failing(failing))),
            unknown_accepted: false,
        };
        let verdict = |asked| judging.vouching(&trusted, &shown, now, asked);
        assert_eq!(verdict(Asked::IfRevoked), Err(Insecure::Fault));
        assert_eq!(verdict(Asked::Whether), Ok(vec![sound.into()]));
    }
}
