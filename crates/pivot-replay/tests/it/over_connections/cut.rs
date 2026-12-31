//! A stretch of the network the test cuts as the party's ACK crosses it: each connection to
//! it is carried on to the node's.

use std::net::SocketAddr;
use std::sync::Arc;

use connections_lab::node::free;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

/// What becomes of the ACK the cut meets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ack {
    /// It is lost with the connection.
    Lost,
    /// It reaches the node once the party has connected again.
    Delivered,
}

pub struct Cut {
    pub at: SocketAddr,
    next: Arc<Notify>,
}

impl Cut {
    /// Stands before `node`, on an address of its own beside it.
    pub async fn before(node: SocketAddr, ack: Ack) -> Self {
        let at = free(&node.ip().to_string());
        let listener = TcpListener::bind(at).await.expect("bound");
        let next = Arc::new(Notify::new());
        let told = next.clone();
        tokio::spawn(async move {
            let (party, _) = listener.accept().await.expect("the party connects");
            let first = tokio::spawn(async move {
                let node = TcpStream::connect(node).await.expect("the node listens");
                until_the_ack(party, node, &told).await
            });
            let mut again = accepted(&listener).await;
            if let (Some((mut node, bytes)), Ack::Delivered) = (first.await.expect("cut"), ack) {
                node.write_all(&bytes).await.expect("the node takes the ACK");
                tokio::spawn(
                    async move { tokio::io::copy(&mut node, &mut tokio::io::sink()).await },
                );
            }
            let mut node = TcpStream::connect(node).await.expect("the node listens");
            let _ = copy_bidirectional(&mut again, &mut node).await;
        });
        Self { at, next }
    }

    /// The next message the party sends is an INVITE that is answered: its ACK is the one
    /// the cut meets.
    pub fn at_the_ack_of_the_next_call(&self) {
        self.next.notify_one();
    }
}

async fn accepted(listener: &TcpListener) -> TcpStream {
    listener.accept().await.expect("the party connects again").0
}

/// Carries `party` and `node` to each other until the ACK of the call `next` tells of: the
/// party's connection ends there, and the ACK's bytes are left with the node's. The ACK is
/// what the party sends first after what the node answered its INVITE.
async fn until_the_ack(
    mut party: TcpStream,
    mut node: TcpStream,
    next: &Notify,
) -> Option<(TcpStream, Vec<u8>)> {
    let (mut of_party, mut of_node) = (vec![0; 65_536], vec![0; 65_536]);
    let (mut told, mut invited, mut answered) = (false, false, false);
    loop {
        tokio::select! {
            biased;
            () = next.notified(), if !told => told = true,
            read = party.read(&mut of_party) => {
                let bytes = &of_party[..read.ok().filter(|n| *n > 0)?];
                if answered {
                    return Some((node, bytes.to_vec()));
                }
                invited = told;
                node.write_all(bytes).await.ok()?;
            }
            read = node.read(&mut of_node) => {
                let bytes = &of_node[..read.ok().filter(|n| *n > 0)?];
                answered = invited;
                party.write_all(bytes).await.ok()?;
            }
        }
    }
}
