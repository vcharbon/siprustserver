//! A test RTP endpoint: plays PCM as PCMU frames (RFC 3551, payload type 0)
//! paced every 20 ms on `tokio::time`, and decodes what it receives back to
//! PCM. Framing and G.711 are the `media` crate's.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use media::codec::{mulaw_decode, mulaw_encode};
use media::rtp::{encode_rtp, is_rtcp, parse_rtp, RtpHeader};
use sip_net::UdpEndpoint;
use tokio::task::JoinHandle;

/// Samples in one 20 ms frame at 8 kHz.
pub const FRAME_SAMPLES: usize = 160;
pub const PTIME: Duration = Duration::from_millis(20);
const PCMU: u8 = 0;

/// What a talker received.
#[derive(Debug, Default, Clone)]
pub struct Heard {
    pub pcm: Vec<i16>,
    pub packets: u64,
    pub bytes: u64,
    pub sources: Vec<SocketAddr>,
}

/// One RTP endpoint on a bound address.
pub struct Talker {
    endpoint: Arc<dyn UdpEndpoint>,
    heard: Arc<Mutex<Heard>>,
    reader: JoinHandle<()>,
}

/// What a play sent, once it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    pub packets: u64,
    pub bytes: u64,
}

impl Talker {
    pub fn new(endpoint: Box<dyn UdpEndpoint>) -> Self {
        let endpoint: Arc<dyn UdpEndpoint> = Arc::from(endpoint);
        let heard = Arc::new(Mutex::new(Heard::default()));
        let reader = {
            let endpoint = endpoint.clone();
            let heard = heard.clone();
            tokio::spawn(async move {
                while let Some(packet) = endpoint.recv().await {
                    let mut heard = heard.lock().unwrap();
                    heard.packets += 1;
                    heard.bytes += packet.raw.len() as u64;
                    if !heard.sources.contains(&packet.src) {
                        heard.sources.push(packet.src);
                    }
                    if is_rtcp(&packet.raw) {
                        continue;
                    }
                    if let Some(rtp) = parse_rtp(&packet.raw) {
                        heard.pcm.extend(mulaw_decode(&rtp.payload));
                    }
                }
            })
        };
        Self { endpoint, heard, reader }
    }

    /// Send `pcm` to `to` as one PCMU frame every 20 ms from now; the task
    /// ends after the last frame with what it sent.
    pub fn play(&self, pcm: Vec<i16>, to: SocketAddr, ssrc: u32) -> JoinHandle<Sent> {
        let endpoint = self.endpoint.clone();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(PTIME);
            let mut sent = Sent { packets: 0, bytes: 0 };
            for (n, frame) in pcm.chunks(FRAME_SAMPLES).enumerate() {
                ticks.tick().await;
                let header = RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    marker: n == 0,
                    payload_type: PCMU,
                    sequence_number: n as u16,
                    timestamp: (n * FRAME_SAMPLES) as u32,
                    ssrc,
                };
                let packet = encode_rtp(&header, &mulaw_encode(frame));
                endpoint.send_to(&packet, to).await.unwrap();
                sent.packets += 1;
                sent.bytes += packet.len() as u64;
            }
            sent
        })
    }

    /// Send `bytes` once to `to`.
    pub async fn send(&self, bytes: &[u8], to: SocketAddr) {
        self.endpoint.send_to(bytes, to).await.unwrap();
    }

    pub fn heard(&self) -> Heard {
        self.heard.lock().unwrap().clone()
    }

    /// Stop reading and unbind; what it heard stays readable from the value
    /// returned.
    pub async fn stop(self) -> Heard {
        self.reader.abort();
        let _ = self.reader.await;
        let heard = self.heard.lock().unwrap().clone();
        drop(self.endpoint);
        heard
    }
}
