//! The relay's double ([`rtpengine_ng::testkit::Relay`]) answering at the
//! control address on its own, each request in the order it comes.

use std::sync::{Arc, Mutex};

use rtpengine_ng::testkit::Relay;
pub use rtpengine_ng::testkit::Stated;
use sip_net::{BindUdpOpts, SignalingNetwork};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::relay::{at, CONTROL};

/// The relay answering at [`CONTROL`].
pub struct Responder {
    relay: Arc<Mutex<Relay>>,
    _task: JoinHandle<()>,
}

impl Responder {
    /// The relay bound at [`CONTROL`] on `net`, answering from now on.
    pub async fn start(net: &dyn SignalingNetwork) -> Responder {
        let endpoint = net.bind_udp(BindUdpOpts::new(at(CONTROL), 64)).await.unwrap();
        let relay = Arc::new(Mutex::new(Relay::default()));
        let (answering, started) = (relay.clone(), Instant::now());
        let task = tokio::spawn(async move {
            while let Some(packet) = endpoint.recv().await {
                let reply = answering.lock().unwrap().answer(started.elapsed(), &packet.raw);
                endpoint.send_to(&reply.expect("a request"), packet.src).await.unwrap();
            }
        });
        Responder { relay, _task: task }
    }

    /// The statements the relay kept, in order.
    pub fn stated(&self) -> Vec<Stated> {
        self.relay.lock().unwrap().stated().to_vec()
    }

    /// The commands the relay applied, in order.
    pub fn applied(&self) -> Vec<String> {
        self.relay.lock().unwrap().applied().to_vec()
    }

    /// The sessions the relay holds.
    pub fn held(&self) -> usize {
        self.relay.lock().unwrap().held().len()
    }

    /// The relay lets `session` go on its own, as at one of its timeouts.
    pub fn lose(&self, session: &str) {
        self.relay.lock().unwrap().lose(session);
    }

    /// The name of the one session the relay holds.
    pub fn only(&self) -> String {
        let held = self.relay.lock().unwrap().held();
        let [name] = held.as_slice() else { panic!("one session held: {held:?}") };
        name.clone()
    }
}
