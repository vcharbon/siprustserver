//! A stretch of the network the test cuts: each connection to it is carried on to the
//! node's, until all are cut at once.

use std::net::SocketAddr;
use std::sync::Arc;

use connections_lab::node::free;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

pub struct Cut {
    pub at: SocketAddr,
    cut: Arc<Notify>,
}

impl Cut {
    /// Stands before `node`, on an address of its own beside it.
    pub async fn before(node: SocketAddr) -> Self {
        let at = free(&node.ip().to_string());
        let listener = TcpListener::bind(at).await.expect("bound");
        let cut = Arc::new(Notify::new());
        let carried = cut.clone();
        tokio::spawn(async move {
            while let Ok((mut party, _)) = listener.accept().await {
                let cut = carried.clone();
                tokio::spawn(async move {
                    let mut node = TcpStream::connect(node).await.expect("the node listens");
                    tokio::select! {
                        _ = copy_bidirectional(&mut party, &mut node) => {}
                        () = cut.notified() => {}
                    }
                });
            }
        });
        Self { at, cut }
    }

    /// Every connection there is ends here.
    pub fn now(&self) {
        self.cut.notify_waiters();
    }
}
