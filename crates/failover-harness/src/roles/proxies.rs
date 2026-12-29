//! What befalls the first of two proxies that share their outside addresses
//! ([`Cluster::start_over_crossed_proxies`]): it holds [`OUTSIDE`] until then, and the
//! second one from then on.

use std::net::SocketAddr;

use crate::cluster::{Cluster, OUTSIDE};

impl Cluster {
    /// [`OUTSIDE`] is led to the second proxy, both alive.
    pub fn move_the_address(&mut self) {
        self.fh.lead_to_the_second(OUTSIDE.parse().expect("an address"));
    }

    /// [`OUTSIDE`] is led to the second proxy, both alive, and no party opens a connection
    /// there.
    pub fn move_the_address_unnoticed(&mut self) {
        self.fh.lead_unnoticed(OUTSIDE.parse().expect("an address"));
    }

    /// The process of the first proxy is killed.
    pub fn kill_the_first_proxy(&mut self) {
        self.move_the_address();
        self.end_the_first_proxy();
    }

    /// The machine of the first proxy vanishes: nothing it was sent is acknowledged.
    pub fn vanish_the_first_proxy(&mut self) {
        let inside = self.proxy.addr();
        let workers: Vec<SocketAddr> = self.nodes().iter().map(|node| node.sip_addr()).collect();
        workers.into_iter().for_each(|worker| self.fh.silence_links_from(inside, worker));
        self.kill_the_first_proxy();
    }

    /// The first proxy, which holds no address any more, exits.
    pub fn end_the_first_proxy(&mut self) {
        self.fh.mark("proxy-a", None, "crash", "its process is gone");
        self.proxy.die();
    }
}
