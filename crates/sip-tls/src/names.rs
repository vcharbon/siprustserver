//! The names this side connects to, looked up in the background and kept: no call
//! waits for a lookup, and a name that is told no more keeps the addresses it had.
//! The certificate a server shows is checked against the name configured, so what
//! an answer is worth decides who is reached first, never who is believed.

use std::collections::{HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::canonical;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

/// What a whole lookup may take, and one question of it.
const LOOKED_UP_WITHIN: Duration = Duration::from_secs(15);
const ANSWERED_WITHIN: Duration = Duration::from_secs(5);

/// The bounds of the time an answer serves, whatever it states.
const LASTS_MIN: Duration = Duration::from_secs(30);
const LASTS_MAX: Duration = Duration::from_secs(3_600);

/// The first and the longest wait after a lookup that gave no address.
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

/// The most servers asked about, and the most addresses kept, of one name.
const PLACES_MAX: usize = 16;

/// The port of SIP over TLS (RFC 3261 §19.1.2).
const PORT: u16 = 5061;

/// One SRV record (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// The records of a name, and how long they serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer<T> {
    /// Empty where the name has none of the kind.
    pub records: Vec<T>,
    pub lasts: Duration,
}

/// Where names are looked up. It is asked in the background, never for a call.
#[async_trait]
pub trait NameLookup: Send + Sync {
    /// The SRV records of `name`.
    async fn services(&self, name: &str) -> Result<Answer<Service>, String>;

    /// The addresses of `name`, of both families.
    async fn addresses(&self, name: &str) -> Result<Answer<IpAddr>, String>;
}

/// A name and what it leads to, looked up again and again until it is dropped.
pub(crate) struct Followed {
    lookup: Arc<dyn NameLookup>,
    places: watch::Receiver<Arc<[SocketAddr]>>,
    following: JoinHandle<()>,
}

impl Drop for Followed {
    fn drop(&mut self) {
        self.following.abort();
    }
}

impl Followed {
    /// Follows `host`, at `port` or where its SRV records say, known to lead to
    /// `known` until it is looked up. Asked on the runtime `on`.
    pub fn new(
        (lookup, on): (Arc<dyn NameLookup>, &Handle),
        (host, port): (Arc<str>, Option<u16>),
        known: Arc<[SocketAddr]>,
    ) -> Self {
        let (told, places) = watch::channel(known);
        let following = on.spawn(follow(lookup.clone(), host, port, told));
        Self { lookup, places, following }
    }

    /// The addresses it leads to, the first to try first.
    pub fn places(&self) -> Arc<[SocketAddr]> {
        self.places.borrow().clone()
    }

    pub fn is_by(&self, lookup: &Arc<dyn NameLookup>) -> bool {
        Arc::ptr_eq(&self.lookup, lookup)
    }
}

async fn follow(
    lookup: Arc<dyn NameLookup>,
    host: Arc<str>,
    port: Option<u16>,
    told: watch::Sender<Arc<[SocketAddr]>>,
) {
    let mut retry = RETRY_MIN;
    loop {
        let asked = timeout(LOOKED_UP_WITHIN, look_up(&lookup, &host, port)).await;
        let wait = match asked.unwrap_or_else(|_| Err("no answer in time".to_string())) {
            Ok((places, lasts)) => {
                told.send_replace(places.into());
                retry = RETRY_MIN;
                lasts.clamp(LASTS_MIN, LASTS_MAX)
            }
            Err(why) => {
                tracing::warn!(%host, %why, "a peer's name leads to no address: those before serve");
                let longer = retry.saturating_mul(2).min(RETRY_MAX);
                std::mem::replace(&mut retry, longer)
            }
        };
        sleep(wait).await;
    }
}

/// What `asking` answers, in its own task and time: a lookup that fails takes
/// nothing with it.
async fn asked<T: Send + 'static>(
    asking: impl std::future::Future<Output = Result<Answer<T>, String>> + Send + 'static,
) -> Result<Answer<T>, String> {
    let asking = tokio::spawn(timeout(ANSWERED_WITHIN, asking));
    match asking.await {
        Ok(Ok(answer)) => answer,
        Ok(Err(_)) => Err("no answer in time".to_string()),
        Err(_) => Err("the lookup failed".to_string()),
    }
}

/// The addresses `host` leads to, one at least, in the order they are tried
/// (RFC 3263 §4.2), and how long they serve.
async fn look_up(
    lookup: &Arc<dyn NameLookup>,
    host: &Arc<str>,
    port: Option<u16>,
) -> Result<(Vec<SocketAddr>, Duration), String> {
    let plain = |port| Service { priority: 0, weight: 0, port, target: host.to_string() };
    let (services, mut lasts) = match port {
        Some(port) => (vec![plain(port)], LASTS_MAX),
        None => {
            let (lookup, name) = (lookup.clone(), format!("_sips._tcp.{host}"));
            let found = asked(async move { lookup.services(&name).await }).await?;
            if found.records.is_empty() {
                (vec![plain(PORT)], found.lasts)
            } else {
                (in_order(found.records), found.lasts)
            }
        }
    };
    let served = services.into_iter().filter(|one| one.port != 0 && !is_root(&one.target));
    let asking = served.take(PLACES_MAX).map(|one| {
        let (lookup, target) = (lookup.clone(), one.target);
        let asking = asked(async move { lookup.addresses(&target).await });
        (one.port, tokio::spawn(asking))
    });
    let asking: Vec<_> = asking.collect();
    let (mut places, mut kept, mut why) = (Vec::new(), HashSet::new(), None);
    for (port, answer) in asking {
        match answer.await.unwrap_or_else(|_| Err("the lookup failed".to_string())) {
            Ok(found) => {
                lasts = lasts.min(found.lasts);
                let sound = found.records.into_iter().filter(leads_to_a_host);
                let places_there = sound.map(|ip| canonical(SocketAddr::new(ip, port)));
                places.extend(places_there.filter(|place| kept.insert(*place)));
            }
            Err(failed) => why = Some(failed),
        }
    }
    places.truncate(PLACES_MAX);
    if places.is_empty() {
        return Err(why.unwrap_or_else(|| "it has none".to_string()));
    }
    Ok((places, lasts))
}

/// Whether an SRV target says that the service is not there (RFC 2782).
fn is_root(target: &str) -> bool {
    target.is_empty() || target == "."
}

fn leads_to_a_host(ip: &IpAddr) -> bool {
    let ip = ip.to_canonical();
    let is_broadcast = matches!(ip, IpAddr::V4(ip) if ip.is_broadcast());
    !(ip.is_unspecified() || ip.is_multicast() || is_broadcast)
}

/// `services` by priority, and those of one priority as their weights draw
/// (RFC 2782).
fn in_order(mut services: Vec<Service>) -> Vec<Service> {
    services.sort_by_key(|one| (one.priority, one.weight));
    let mut services = VecDeque::from(services);
    let mut ordered = Vec::with_capacity(services.len());
    while let Some(first) = services.front() {
        let of_it = services.iter().take_while(|one| one.priority == first.priority);
        let weights: Vec<u64> = of_it.map(|one| u64::from(one.weight)).collect();
        let drawn = draw(&weights, RandomState::new().hash_one(ordered.len()));
        let Some(one) = services.remove(drawn) else { break };
        ordered.push(one);
    }
    ordered
}

/// Which of `weights`, the lightest first, `random` draws: each in proportion to
/// its own, one of no weight seldom.
fn draw(weights: &[u64], random: u64) -> usize {
    let sum: u64 = weights.iter().sum();
    let at = random % sum.saturating_add(1);
    let mut reached = 0_u64;
    let is_it = |weight: &u64| {
        reached = reached.saturating_add(*weight);
        reached >= at
    };
    weights.iter().position(is_it).unwrap_or_default()
}

#[cfg(test)]
#[path = "names_tests.rs"]
mod tests;
