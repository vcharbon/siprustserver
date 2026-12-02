//! A relay that answers on its own, as rtpengine answers the requests the
//! port sends: an opening's placeholder `offer` holds the session and states
//! the port facing the callee, its placeholder `answer` the port facing the
//! caller; an `answer` of a party is kept as that side's statement; each of
//! them on a session not held is `Unknown call-id`; a `delete` lets the
//! session go with its statistics, or warns it is not found; a `list` names
//! the sessions held; a `query` of a session held answers its statistics,
//! of one not held `Unknown call-id`. Each session's ports come two by two
//! from 30000.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rtpengine_ng::bencode::Value;
use rtpengine_ng::frame;
use sip_net::{BindUdpOpts, SignalingNetwork};
use tokio::task::JoinHandle;

use crate::relay::{at, described, s, CONTROL, OK, UNKNOWN};

/// A party's statement the relay kept: the session, the side's tag, the
/// description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    pub session: String,
    pub side: String,
    pub sdp: String,
}

/// The ports of a session held: facing the callee, facing the caller.
type Held = BTreeMap<String, (u16, u16)>;

/// The relay answering at [`CONTROL`], what it was told, what it holds.
pub struct Responder {
    pub stated: Arc<Mutex<Vec<Stated>>>,
    pub held: Arc<Mutex<Held>>,
    _task: JoinHandle<()>,
}

impl Responder {
    /// The relay bound at [`CONTROL`] on `net`, answering from now on.
    pub async fn start(net: &dyn SignalingNetwork) -> Responder {
        let endpoint = net.bind_udp(BindUdpOpts::new(at(CONTROL), 64)).await.unwrap();
        let stated = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::new(Mutex::new(Held::new()));
        let (told, holding) = (stated.clone(), held.clone());
        let task = tokio::spawn(async move {
            let mut next_port = 30_000;
            while let Some(packet) = endpoint.recv().await {
                let datagram = answer(&packet.raw, &holding, &told, &mut next_port);
                endpoint.send_to(&datagram, packet.src).await.unwrap();
            }
        });
        Responder { stated, held, _task: task }
    }

    /// The statements the relay kept, in order.
    pub fn stated(&self) -> Vec<Stated> {
        self.stated.lock().unwrap().clone()
    }

    /// The sessions the relay holds.
    pub fn held(&self) -> usize {
        self.held.lock().unwrap().len()
    }

    /// The relay lets `session` go on its own, as at one of its timeouts.
    pub fn lose(&self, session: &str) {
        self.held.lock().unwrap().remove(session);
    }

    /// The name of the one session the relay holds.
    pub fn only(&self) -> String {
        let held = self.held.lock().unwrap();
        assert_eq!(held.len(), 1, "one session held");
        held.keys().next().unwrap().clone()
    }
}

/// The reply datagram of the request `raw`, the sessions `held` and the
/// statements `told` brought up to date, a new session's ports from
/// `next_port`.
fn answer(
    raw: &[u8],
    held: &Mutex<Held>,
    told: &Mutex<Vec<Stated>>,
    next_port: &mut u16,
) -> Vec<u8> {
    let frame = frame::read(raw).unwrap();
    let text = |key: &str| frame.body.get(key).and_then(Value::as_text);
    let session = text("call-id").unwrap_or_default().to_owned();
    let placeholder = frame.body.get("replace").is_some();
    let mut held = held.lock().unwrap();
    let reply = match text("command").unwrap() {
        "offer" => {
            let ports = held.entry(session).or_insert_with(|| {
                *next_port += 4;
                (*next_port - 4, *next_port - 2)
            });
            described(ports.0)
        }
        "answer" => match held.get(&session) {
            None => UNKNOWN.to_owned(),
            Some(ports) if placeholder => described(ports.1),
            Some(_) => {
                let side = text("to-tag").unwrap().to_owned();
                let sdp = text("sdp").unwrap().to_owned();
                told.lock().unwrap().push(Stated { session, side, sdp });
                OK.to_owned()
            }
        },
        "delete" => match held.remove(&session) {
            Some(_) => format!("d{}de{}{}e", s("tags"), s("result"), s("ok")),
            None => format!(
                "d{}{}{}{}e",
                s("warning"),
                s("Call-ID not found or tags didn't match"),
                s("result"),
                s("ok")
            ),
        },
        "list" => {
            let names: String = held.keys().map(|name| s(name)).collect();
            format!("d{}l{names}e{}{}e", s("calls"), s("result"), s("ok"))
        }
        "query" => match held.get(&session) {
            Some(_) => format!("d{}{}{}dee", s("result"), s("ok"), s("tags")),
            None => UNKNOWN.to_owned(),
        },
        other => panic!("the port sent {other:?}"),
    };
    frame::write(frame.cookie, reply.as_bytes())
}
