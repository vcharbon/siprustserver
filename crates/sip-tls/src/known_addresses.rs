//! The addresses peers proved themselves from: worth a place among the connections
//! being secured that strangers may not take. It lets nobody in: whoever comes from
//! one shows its certificate as any other.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sip_net::stream::{site_of, PeerName};
use tokio::time::Instant;

/// Which addresses are known beside those of the destinations and of the peers without a
/// certificate. It is asked for each connection, before anything of it is read: it
/// must be quick and must not block.
pub trait KnownAddresses: Send + Sync {
    /// `peer` proved who it is from `address`.
    fn proved(&self, address: IpAddr, peer: &PeerName);

    fn knows(&self, address: IpAddr) -> bool;
}

/// The addresses kept, all peers together, and those of one peer: one that moves
/// about, or whose key is stolen, fills no more.
const MOST: usize = 4_096;
const MOST_OF_ONE: usize = 16;

struct Proved {
    peer: PeerName,
    at: Instant,
}

/// The addresses peers proved themselves from of late, in memory: forgotten as the
/// process ends. An IPv6 one stands for its /64. One that several share stays the first's:
/// no other has it forgotten.
pub struct RecentPeers {
    kept_for: Duration,
    proved: Mutex<HashMap<IpAddr, Proved>>,
}

impl Default for RecentPeers {
    fn default() -> Self {
        Self::kept_for(Duration::from_secs(24 * 3_600))
    }
}

impl RecentPeers {
    /// Each address known for `kept_for` from the last connection of a peer there.
    pub fn kept_for(kept_for: Duration) -> Self {
        Self { kept_for, proved: Mutex::default() }
    }

    fn proved_at(&self) -> MutexGuard<'_, HashMap<IpAddr, Proved>> {
        self.proved.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Forgets the address proved the longest ago of those `among`.
fn forget_oldest(proved: &mut HashMap<IpAddr, Proved>, among: impl Fn(&Proved) -> bool) {
    let of_them = proved.iter().filter(|(_, one)| among(one));
    let oldest = of_them.min_by_key(|(_, one)| one.at).map(|(address, _)| *address);
    if let Some(oldest) = oldest {
        proved.remove(&oldest);
    }
}

impl KnownAddresses for RecentPeers {
    fn proved(&self, address: IpAddr, peer: &PeerName) {
        let mut proved = self.proved_at();
        let site = site_of(address);
        let fresh = |one: &&mut Proved| one.peer != *peer && one.at.elapsed() < self.kept_for;
        if let Some(of_another) = proved.get_mut(&site).filter(fresh) {
            of_another.at = Instant::now();
            return;
        }
        proved.remove(&site);
        if proved.values().filter(|one| one.peer == *peer).count() >= MOST_OF_ONE {
            forget_oldest(&mut proved, |one| one.peer == *peer);
        }
        if proved.len() >= MOST {
            forget_oldest(&mut proved, |_| true);
        }
        proved.insert(site, Proved { peer: peer.clone(), at: Instant::now() });
    }

    fn knows(&self, address: IpAddr) -> bool {
        let proved = self.proved_at();
        proved.get(&site_of(address)).is_some_and(|one| one.at.elapsed() < self.kept_for)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> PeerName {
        PeerName::new(text).expect("a name")
    }

    fn ip(n: u32) -> IpAddr {
        std::net::Ipv4Addr::from_bits(0x0A00_0000 | n).into()
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_is_known_for_a_while_from_the_last_connection_there() {
        let known = RecentPeers::kept_for(Duration::from_secs(60));
        assert!(!known.knows(ip(1)));
        known.proved(ip(1), &name("box"));
        tokio::time::advance(Duration::from_secs(40)).await;
        known.proved(ip(1), &name("box"));
        tokio::time::advance(Duration::from_secs(40)).await;
        assert!(known.knows(ip(1)) && !known.knows(ip(2)));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(!known.knows(ip(1)));
    }

    /// A stolen key makes few addresses known, and hides nobody else's.
    #[tokio::test(start_paused = true)]
    async fn one_peer_has_so_many_and_the_oldest_makes_way() {
        let known = RecentPeers::default();
        known.proved(ip(1), &name("quiet"));
        for n in 100..200 {
            tokio::time::advance(Duration::from_millis(1)).await;
            known.proved(ip(n), &name("restless"));
        }
        let left: Vec<u32> = (100..200).filter(|n| known.knows(ip(*n))).collect();
        assert_eq!(left, (184..200).collect::<Vec<_>>());
        assert!(known.knows(ip(1)));
    }

    /// Who has all it may loses none by coming back.
    #[tokio::test(start_paused = true)]
    async fn an_address_proved_again_costs_no_other() {
        let known = RecentPeers::default();
        for n in 0..16 {
            known.proved(ip(n), &name("box"));
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        known.proved(ip(9), &name("box"));
        assert!((0..16).all(|n| known.knows(ip(n))));
    }

    /// An address several peers prove themselves from stays known whatever one of them
    /// does.
    #[tokio::test(start_paused = true)]
    async fn no_peer_has_a_shared_address_forgotten() {
        let known = RecentPeers::default();
        known.proved(ip(1), &name("honest"));
        for n in [1].into_iter().chain(100..200) {
            tokio::time::advance(Duration::from_millis(1)).await;
            known.proved(ip(n), &name("restless"));
        }
        assert!(known.knows(ip(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn so_many_are_kept_in_all() {
        let known = RecentPeers::default();
        for n in 0..5_000 {
            tokio::time::advance(Duration::from_millis(1)).await;
            known.proved(ip(n), &name(&format!("box{n}")));
        }
        assert_eq!(known.proved_at().len(), MOST);
        assert!(known.knows(ip(4_999)) && !known.knows(ip(0)));
    }
}
