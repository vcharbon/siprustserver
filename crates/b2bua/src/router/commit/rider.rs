//! What the router sends behind a call's latest write outside a handler
//! turn's commit: the caller's 100 after the creation write, the answer to a
//! request it refused, the server transactions another copy answered. A
//! rider reports no turn mark.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::{SipRequest, SipResponse};
use sip_txn::{HomeId, ServerTxnKey};

use super::steps::Steps;
use super::turn_entry::report_panicked;
use crate::router::outbox::Effects;
use crate::router::RouterCtx;

/// One thing the router sends behind a call's latest write.
pub enum Rider {
    /// The caller's 100 to the INVITE whose call the write created.
    Trying(Box<SipRequest>),
    /// The router's answer to a request it refused, to where it is sent and
    /// from the home the request arrived on.
    Answer(Box<SipResponse>, SocketAddr, HomeId),
    /// The server transactions of requests another copy answered.
    Relinquish(Vec<ServerTxnKey>),
}

impl Rider {
    /// What sending it for `call_ref` does once the outbox releases it: the
    /// turn probe's rider step, then the send. It never panics: a panic is
    /// reported as a turn's entry reports its own ([`report_panicked`]), and
    /// resolves to `false`.
    fn into_effects(self, ctx: Arc<RouterCtx>, call_ref: String) -> Effects {
        Box::new(move |released| {
            Box::pin(async move {
                let mut steps = Steps::default();
                let rider = async {
                    ctx.turn_probe.rider_step(&ctx.config.self_ordinal, &call_ref).await;
                    self.send(&ctx).await;
                };
                steps.run(rider).await;
                report_panicked(&ctx, &call_ref, steps, released)
            })
        })
    }

    /// Send it through the transaction layer.
    async fn send(self, ctx: &RouterCtx) {
        match self {
            Rider::Trying(invite) => {
                let _ = ctx.txn.release_trying(&invite).await;
            }
            Rider::Answer(answer, dest, home) => {
                let _ = ctx.txn.send_response_on(*answer, dest, home).await;
            }
            Rider::Relinquish(keys) => {
                for key in keys {
                    let _ = ctx.txn.relinquish_server(key).await;
                }
            }
        }
    }
}

/// Queue `rider` on `call_ref`'s outbox behind the call's latest write, read
/// as this is called; the returned push is awaited at once, and resolves to
/// `false` when the rider was sent within it and panicked.
pub fn behind_the_write<'a>(
    ctx: &'a Arc<RouterCtx>,
    call_ref: &'a str,
    rider: Rider,
) -> impl Future<Output = bool> + 'a {
    let wait = ctx.state.hold_target(call_ref);
    ctx.outboxes.push(call_ref, wait, rider.into_effects(ctx.clone(), call_ref.to_string()))
}
