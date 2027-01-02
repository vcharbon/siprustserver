//! A call anchored in the clear, or secured at both sides on a relay that ends
//! SRTP: a test of a call's life runs in each.

use std::sync::Arc;

use b2bua::anchor::MediaSecurity;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::B2buaSut;

use crate::door::Door;
use crate::scene::{Anchored, ANSWER, OFFER};
use crate::secured::{every_suite, key, line, securing, GCM_256};

/// How the sides of a test's call cross.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    Clear,
    Secured,
}

/// The test run in the clear, then with both sides of its call secured.
macro_rules! on_both {
    ($($name:ident),+ $(,)?) => {
        $(mod $name {
            use crate::either::Media;

            #[tokio::test(start_paused = true)]
            async fn in_the_clear() {
                super::$name(Media::Clear).await;
            }

            #[tokio::test(start_paused = true)]
            async fn secured() {
                super::$name(Media::Secured).await;
            }
        })+
    };
}
pub(crate) use on_both;

impl Media {
    /// The scene, on a relay of `pairs` pairs.
    pub async fn anchored(self, name: &str, pairs: u16) -> Anchored {
        if self == Self::Clear {
            return Anchored::new(name, pairs).await;
        }
        let both = MediaSecurity { caller: every_suite(), callee: every_suite() };
        secured(name, pairs, both).await.0
    }

    /// Alice's offer.
    pub fn offer(self) -> String {
        self.described(OFFER, 0x10)
    }

    /// Bob's answer.
    pub fn answer(self) -> String {
        self.described(ANSWER, 0x40)
    }

    fn described(self, sdp: &str, first: u8) -> String {
        match self {
            Self::Clear => sdp.to_owned(),
            Self::Secured => securing(sdp, &[line(1, GCM_256, &key(GCM_256, first))]),
        }
    }
}

/// An anchored scene routing every call to bob, its sides secured as
/// `security` states, on a relay that ends SRTP behind a door.
pub async fn secured(name: &str, pairs: u16, security: MediaSecurity) -> (Anchored, Door) {
    let door = Door::new();
    let build = |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.features.media_security = Some(security.clone());
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build())).keep_terminated_calls()
    };
    let port = |anchor: media_anchor::RelayAnchor| door.telling(anchor.securing());
    let anchored = Anchored::on_network(name, pairs, |net| door.on(net), port, build).await;
    (anchored, door)
}
