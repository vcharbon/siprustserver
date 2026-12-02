//! `RealHttpNetwork` — the production transport (feature `real`).
//!
//! Server: a tokio `TcpListener` (`listener`: explicit backlog, paced accept
//! errors) handing each connection, `TCP_NODELAY` set, to hyper's HTTP/1.1
//! `serve_connection` (keep-alive on by default, so a client's pooled
//! connection serves many requests). Each request is answered with its remote
//! address (`peer`) and its receipt (`receipt`) in scope. Client: a pooled
//! hyper-util client built from [`ClientSettings`] (connect timeout, idle
//! timeout, TCP keepalive, TCP user timeout, a ceiling on every request, the
//! ejection rules, the answer body cap), shared by the addressed
//! [`request`](HttpTransport::request); a backend gets a client of its own
//! ([`HttpTransport::client`], `real_client`).
//!
//! The server holds each service's connections to the limits it states
//! ([`HttpService::limits`], [`ServerLimits`]), read once at `serve`: a peer
//! it does not admit ([`HttpService::admits`]) and a connection past its
//! cap closed at accept, before a byte is read; a body up to its bound
//! ([`MAX_BODY_BYTES`] by default) and within its deadline; a head up to its
//! bound and within its deadline; an idle connection within its deadline.
//! Each refusal is reported to the service ([`HttpService::refused`]). The
//! default limits time nothing. The client reads an answer body up to its
//! settings' `max_body_bytes`.
//!
//! No TLS: this is internal cluster `http://` traffic. The caller owns its
//! budget; this layer surfaces transport failures as [`HttpError`],
//! classified as `cause` reads them.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Incoming};
use hyper::header::{HeaderValue, CONNECTION};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::task::{JoinHandle, JoinSet};

use super::receipt::{self, Receipt};
use super::watch::{Phase, Watch, Watched};
use super::{
    listener, peer, BindError, HttpAnswer, HttpClient, HttpError, HttpRequest, HttpResponse,
    HttpServerHandle, HttpService, HttpTransport, Refusal, ServerLimits,
};
use crate::resolved_target::ResolvedTarget;
use crate::settings::ClientSettings;

/// The real HTTP transport. Clone shares the pooled client.
#[derive(Clone)]
pub struct RealHttpNetwork {
    client: Arc<super::real_client::RealClient>,
}

impl Default for RealHttpNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl RealHttpNetwork {
    /// Build with a pooled keep-alive client under the default
    /// [`ClientSettings`] (no TLS).
    pub fn new() -> Self {
        Self::with_settings(&ClientSettings::default())
    }

    /// Build with a pooled keep-alive client under `settings` (no TLS).
    pub fn with_settings(settings: &ClientSettings) -> Self {
        Self { client: Arc::new(super::real_client::RealClient::new(settings, None, None)) }
    }
}

/// A running real server: aborts its accept loop, and with it every open
/// connection, on drop.
struct RealServerHandle {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl HttpServerHandle for RealServerHandle {
    fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for RealServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[async_trait]
impl HttpTransport for RealHttpNetwork {
    async fn serve(
        &self,
        addr: SocketAddr,
        service: Arc<dyn HttpService>,
    ) -> Result<Box<dyn HttpServerHandle>, BindError> {
        let listener = listener::bind(addr).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                BindError::AlreadyInUse(addr)
            } else {
                BindError::Io(e.to_string())
            }
        })?;
        let local = listener.local_addr().map_err(|e| BindError::Io(e.to_string()))?;

        let limits = service.limits();
        let task = tokio::spawn(async move {
            // Dropped with this task when the handle aborts it, which aborts
            // every connection still open (a withheld answer included).
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((stream, peer)) => {
                            while connections.try_join_next().is_some() {}
                            if let Some(refusal) = refusal_at_accept(&*service, &limits, peer, connections.len()) {
                                drop(stream);
                                service.refused(refusal);
                                continue;
                            }
                            // Answers are small: none waits on Nagle for the client's ACK.
                            let _ = stream.set_nodelay(true);
                            connections.spawn(serve_connection(stream, peer, service.clone(), limits));
                        }
                        Err(e) => {
                            if let Some(backoff) = listener::accept_backoff(&e) {
                                tracing::debug!(error = %e, ?backoff, "http server accept failed");
                                tokio::time::sleep(backoff).await;
                            }
                        }
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });

        Ok(Box::new(RealServerHandle { addr: local, task }))
    }

    async fn request(&self, dst: SocketAddr, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        // `req.path` is a path-and-query target, so the query string rides along.
        let uri = format!("http://{dst}{}", req.path);
        self.client.send(&dst.to_string(), &uri, req).await
    }

    fn client(
        self: Arc<Self>,
        target: Arc<ResolvedTarget>,
        settings: &ClientSettings,
    ) -> Arc<dyn HttpClient> {
        Arc::new(super::real_client::NamedClient::new(target, settings))
    }
}

/// Why a connection from `peer` is closed at its accept, before a byte is
/// read, while `held` connections are open: a peer `service` does not
/// admit, then a connection past the cap of `limits`.
fn refusal_at_accept(
    service: &dyn HttpService,
    limits: &ServerLimits,
    peer: SocketAddr,
    held: usize,
) -> Option<Refusal> {
    if !service.admits(peer) {
        return Some(Refusal::Unadmitted);
    }
    let over = limits.max_connections.is_some_and(|cap| held >= cap.get());
    over.then_some(Refusal::OverCap)
}

/// Serve one accepted connection until the peer closes it, or until it
/// passes a deadline of `limits`. A service answering [`HttpAnswer::Abort`]
/// fails the exchange, and hyper closes the connection without writing a
/// response (RFC 9112 §9.6).
async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    service: Arc<dyn HttpService>,
    limits: ServerLimits,
) {
    let _open = Opened::announce(service.clone());
    let watch = Watch::new();
    let io = TokioIo::new(Watched::new(stream, watch.clone()));
    let refused = service.clone();
    let handler_watch = watch.clone();
    let handler = service_fn(move |req: Request<Incoming>| {
        // hyper calls this once the head is read: the receipt precedes the body.
        let received = Receipt::now();
        let svc = service.clone();
        let watch = handler_watch.clone();
        watch.enter(Phase::Busy);
        async move {
            let method = req.method().to_string();
            // path_and_query preserves the query string (`?debug=true`); fall
            // back to the bare path.
            let path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| req.uri().path().to_string());
            let headers = req
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            let body = req.into_body();
            let max = limits.max_body_bytes;
            if body.size_hint().lower() > u64::try_from(max).unwrap_or(u64::MAX) {
                svc.refused(Refusal::TooLarge);
                return Ok(content_too_large());
            }
            let collected = Limited::new(body, max).collect();
            let collected = match limits.body {
                Some(deadline) => match tokio::time::timeout(deadline, collected).await {
                    Ok(collected) => collected,
                    Err(_) => {
                        svc.refused(Refusal::BodyDeadline);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "the body took longer than its deadline",
                        ));
                    }
                },
                None => collected.await,
            };
            let body = match collected {
                Ok(collected) => collected.to_bytes().to_vec(),
                Err(e) if e.is::<LengthLimitError>() => {
                    svc.refused(Refusal::TooLarge);
                    return Ok(content_too_large());
                }
                Err(e) => {
                    svc.refused(Refusal::Malformed);
                    return Err(std::io::Error::other(e));
                }
            };
            let req = HttpRequest { method, path, headers, body };
            let answer = receipt::scope(received, peer::scope(peer, svc.answer(req)));
            let answer = answer.await;
            watch.enter(Phase::Idle);
            let resp = match answer {
                HttpAnswer::Response(resp) => resp,
                HttpAnswer::Abort => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "the service closed the connection without a response",
                    ));
                }
            };
            let mut builder = Response::builder().status(resp.status);
            for (name, value) in &resp.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            // A status or header HTTP cannot carry closes the connection
            // without a response, as an abort does.
            builder.body(Full::new(Bytes::from(resp.body))).map_err(std::io::Error::other)
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    if let Some(max) = limits.max_head_bytes {
        builder.max_buf_size(max.max(MIN_HEAD_BYTES));
    }
    let connection = builder.serve_connection(io, handler);
    let ended = if limits.times_connections() {
        tokio::select! {
            ended = connection => ended,
            refusal = watch.passed(&limits) => {
                refused.refused(refusal);
                return;
            }
        }
    } else {
        connection.await
    };
    if let Err(e) = ended {
        if e.is_parse() || e.is_parse_too_large() {
            refused.refused(Refusal::Malformed);
        }
    }
}

/// The smallest head buffer hyper takes ([`ServerLimits::max_head_bytes`]).
const MIN_HEAD_BYTES: usize = 8_192;

/// One accepted connection as its service hears of it: opened when made,
/// closed when dropped, the connection task aborted with its server included.
struct Opened(Arc<dyn HttpService>);

impl Opened {
    fn announce(service: Arc<dyn HttpService>) -> Self {
        service.connection_opened();
        Self(service)
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        self.0.connection_closed();
    }
}

/// `413 Content Too Large` (RFC 9110 §15.5.14) closing the connection: the
/// rest of the request body is never read. A declared length past the cap is
/// answered on the head, before any of the body.
fn content_too_large() -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
    resp.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}
