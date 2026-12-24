//! A lookup of names that answers from memory.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use sip_tls::{Answer, NameLookup, Service};

/// What the next questions draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaves {
    Answers,
    Refuses,
    Hangs,
    Panics,
}

struct Told {
    services: HashMap<String, Vec<Service>>,
    addresses: HashMap<String, Vec<IpAddr>>,
    lasts: Duration,
    behaves: Behaves,
    asked: Vec<String>,
}

/// Names a test points where it likes, while they are followed.
pub struct MemoryNames(Mutex<Told>);

impl Default for MemoryNames {
    fn default() -> Self {
        Self(Mutex::new(Told {
            services: HashMap::new(),
            addresses: HashMap::new(),
            lasts: Duration::from_secs(60),
            behaves: Behaves::Answers,
            asked: Vec::new(),
        }))
    }
}

impl MemoryNames {
    fn told(&self) -> MutexGuard<'_, Told> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `name` has the `addresses` from now on.
    pub fn point(&self, name: &str, addresses: &[&str]) {
        let addresses = addresses.iter().map(|ip| ip.parse().expect("an address")).collect();
        self.told().addresses.insert(name.to_string(), addresses);
    }

    /// `domain` has the SRV records of SIP over TLS `(priority, weight, port,
    /// target)` from now on.
    pub fn serve(&self, domain: &str, records: &[(u16, u16, u16, &str)]) {
        let read = |&(priority, weight, port, target): &(u16, u16, u16, &str)| Service {
            priority,
            weight,
            port,
            target: target.to_string(),
        };
        let records = records.iter().map(read).collect();
        self.told().services.insert(format!("_sips._tcp.{domain}"), records);
    }

    /// Every answer serves for `lasts` from now on.
    pub fn last(&self, lasts: Duration) {
        self.told().lasts = lasts;
    }

    pub fn behave(&self, behaves: Behaves) {
        self.told().behaves = behaves;
    }

    /// The names asked for since the last call.
    pub fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.told().asked)
    }

    async fn answer<T: Clone>(
        &self,
        name: &str,
        records: impl Fn(&Told) -> &HashMap<String, Vec<T>>,
    ) -> Result<Answer<T>, String> {
        let (behaves, answer) = {
            let mut told = self.told();
            told.asked.push(name.to_string());
            let records = records(&told).get(name).cloned().unwrap_or_default();
            (told.behaves, Answer { records, lasts: told.lasts })
        };
        match behaves {
            Behaves::Answers => Ok(answer),
            Behaves::Refuses => Err("refused".to_string()),
            Behaves::Hangs => std::future::pending().await,
            Behaves::Panics => panic!("a fault of the lookup"),
        }
    }
}

#[async_trait]
impl NameLookup for MemoryNames {
    async fn services(&self, name: &str) -> Result<Answer<Service>, String> {
        self.answer(name, |told| &told.services).await
    }

    async fn addresses(&self, name: &str) -> Result<Answer<IpAddr>, String> {
        self.answer(name, |told| &told.addresses).await
    }
}
