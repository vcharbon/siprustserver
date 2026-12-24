//! What the uses a certificate states for its key count for: nothing, unless the
//! settings say so.

use std::sync::{Arc, Mutex};

use sip_net::stream::Insecure;
use sip_tls::{KeyUse, KeyUsePolicy, StatedUses, Tls};
use sip_tls_testkit::{Holder, Issued, Purpose, TestAuthority};

use crate::dialling::{dialled, server, trunk, TRUNK};
use crate::setup::*;

const CLIENT: Purpose = Purpose::ClientAuth;
const SERVER: Purpose = Purpose::ServerAuth;
const SIGNING: Purpose = Purpose::CodeSigning;

fn sip_domain() -> Purpose {
    Purpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 20])
}

/// Boxes that connect and a trunk connected to, under authorities of a common
/// region.
struct Uses {
    world: World,
    carriers: TestAuthority,
}

impl Uses {
    fn new() -> Self {
        Self { world: World::new(), carriers: TestAuthority::new("carriers") }
    }

    fn tls(&self, key_use: KeyUse) -> Tls {
        let mut settings = self.world.settings();
        settings.destinations = vec![trunk(&self.carriers)];
        settings.key_use = key_use;
        Tls::new(&settings, clock()).expect("serves")
    }

    /// Why a box is refused, and why a trunk is, each stating `own` under an
    /// authority that states `region`.
    async fn refused(
        &self,
        tls: &Tls,
        own: &[Purpose],
        region: &[Purpose],
    ) -> [Option<Insecure>; 2] {
        let issued = |by: &TestAuthority, name: &str| -> Issued {
            let holder = Holder { purposes: own.to_vec(), ..Holder::of(&[name]) };
            by.subordinate_stating("region", region).issue(&holder)
        };
        let a_box = issued(&self.world.customers, "a.boxes.example");
        let trunk = issued(&self.carriers, TRUNK);
        let trunk = dialled(tls, 5, server(&trunk, &trunk, V13)).await.0;
        [verdict(tls, &a_box).await.err(), trunk.err()]
    }
}

const REFUSED: Option<Insecure> = Some(Insecure::Untrusted);

#[tokio::test]
async fn any_use_is_accepted_of_every_certificate_by_default() {
    let uses = Uses::new();
    let tls = uses.tls(KeyUse::default());
    let stated = [vec![], vec![CLIENT], vec![SERVER], vec![SIGNING], vec![sip_domain()]];
    for own in &stated {
        for region in &stated {
            let refused = uses.refused(&tls, own, region).await;
            assert_eq!(refused, [None, None], "{own:?} under {region:?}");
        }
    }
}

#[tokio::test]
async fn authentication_is_asked_of_each_certificate_that_states_a_use() {
    let uses = Uses::new();
    let tls = uses.tls(KeyUse::Authentication);
    for (own, region, expected) in [
        (vec![], vec![], [None, None]),
        (vec![SERVER], vec![], [None, None]),
        (vec![], vec![SERVER, SIGNING], [None, None]),
        (vec![CLIENT], vec![], [None, REFUSED]),
        (vec![], vec![CLIENT], [None, REFUSED]),
        (vec![SIGNING], vec![], [REFUSED, REFUSED]),
        (vec![], vec![SIGNING], [REFUSED, REFUSED]),
    ] {
        let refused = uses.refused(&tls, &own, &region).await;
        assert_eq!(refused, expected, "{own:?} under {region:?}");
    }
}

/// Of a peer's own certificate the use of RFC 5924, stated; of an authority's
/// anything. Keeps what it was asked.
#[derive(Default)]
struct SipAlone {
    asked: Mutex<Vec<(String, bool, bool, usize)>>,
}

impl KeyUsePolicy for SipAlone {
    fn accepts(&self, stated: &StatedUses<'_>) -> bool {
        let asked =
            (stated.authority.to_string(), stated.is_own, stated.is_server, stated.purposes.len());
        self.asked.lock().unwrap().push(asked);
        !stated.is_own || *stated.purposes == [vec![1, 3, 6, 1, 5, 5, 7, 3, 20]]
    }
}

#[tokio::test]
async fn a_policy_may_be_as_strict_as_it_wants() {
    let uses = Uses::new();
    let policy = Arc::new(SipAlone::default());
    let tls = uses.tls(KeyUse::Judged(policy.clone()));
    for (own, region, expected) in [
        (vec![sip_domain()], vec![], [None, None]),
        (vec![sip_domain()], vec![SIGNING], [None, None]),
        (vec![], vec![], [REFUSED, REFUSED]),
        (vec![CLIENT, SERVER], vec![], [REFUSED, REFUSED]),
        (vec![sip_domain(), SERVER], vec![], [REFUSED, REFUSED]),
    ] {
        let refused = uses.refused(&tls, &own, &region).await;
        assert_eq!(refused, expected, "{own:?} under {region:?}");
    }
    let asked = policy.asked.lock().unwrap();
    for (authority, is_server) in [("customers", false), ("carriers", true)] {
        for (is_own, stated) in [(true, 1), (true, 0), (false, 1), (false, 0)] {
            let one = (authority.to_string(), is_own, is_server, stated);
            assert!(asked.contains(&one), "{one:?}");
        }
    }
    assert!(asked.iter().all(|(authority, _, server, _)| (authority == "carriers") == *server));
}

struct Failing;

impl KeyUsePolicy for Failing {
    fn accepts(&self, _: &StatedUses<'_>) -> bool {
        panic!("a fault of the policy")
    }
}

#[tokio::test]
async fn a_policy_that_panics_refuses_the_peer() {
    let uses = Uses::new();
    let tls = uses.tls(KeyUse::Judged(Arc::new(Failing)));
    assert_eq!(uses.refused(&tls, &[], &[]).await, [REFUSED, REFUSED]);
}
