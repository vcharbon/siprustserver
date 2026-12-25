//! [`NameServers`]: a [`NameLookup`] that asks the name servers of the system, or
//! those stated. What it answers is not kept here: its caller asks again as an
//! answer ends.

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::rr::{RData, Record};
use hickory_resolver::{ResolverBuilder, TokioResolver};
use sip_tls::{Answer, NameLookup, Service};

/// The wait for one server's answer, and how often it is asked once more: under the
/// time a caller gives the whole question.
const ANSWERED_WITHIN: Duration = Duration::from_secs(2);
const ASKED_AGAIN: usize = 1;

/// The name servers names are looked up at.
pub struct NameServers(TokioResolver);

impl NameServers {
    /// Those of the system, as it states them now, its hosts file first.
    pub fn of_system() -> Result<Self, String> {
        let stated = TokioResolver::builder_tokio().map_err(|e| e.to_string())?;
        Self::built(stated)
    }

    /// Those at `servers`, asked over UDP, and over TCP where an answer is too long.
    pub fn at(servers: &[SocketAddr]) -> Result<Self, String> {
        let stated = servers.iter().map(|server| {
            let ways = [ConnectionConfig::udp(), ConnectionConfig::tcp()];
            let there = ways.map(|mut way| {
                way.port = server.port();
                way
            });
            NameServerConfig::new(server.ip(), true, there.to_vec())
        });
        let config = ResolverConfig::from_parts(None, Vec::new(), stated.collect());
        Self::built(TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()))
    }

    fn built(mut builder: ResolverBuilder<TokioRuntimeProvider>) -> Result<Self, String> {
        let options = builder.options_mut();
        options.cache_size = 0;
        options.timeout = ANSWERED_WITHIN;
        options.attempts = ASKED_AGAIN;
        options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        builder.build().map(Self).map_err(|e| e.to_string())
    }
}

/// `name` whole, so that no domain of the system is tried after it.
fn whole(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// The records `read` finds in an answer, which serves as long as the shortest of
/// them. A server that says there is none answers so; one that fails does not.
fn answer<T>(
    asked: Result<&[Record], NetError>,
    read: impl Fn(&RData) -> Option<T>,
) -> Result<Answer<T>, String> {
    let (records, seconds) = match asked {
        Ok(all) => {
            let shortest = all.iter().map(|record| record.ttl).min();
            (all.iter().filter_map(|record| read(&record.data)).collect(), shortest)
        }
        Err(NetError::Dns(DnsError::NoRecordsFound(none))) => (Vec::new(), none.negative_ttl),
        Err(failed) => return Err(failed.to_string()),
    };
    let lasts = Duration::from_secs(seconds.unwrap_or_default().into());
    Ok(Answer { records, lasts })
}

fn service(record: &RData) -> Option<Service> {
    let RData::SRV(one) = record else { return None };
    let target = one.target.to_ascii();
    let target = if one.target.is_root() { target } else { target.trim_end_matches('.').into() };
    Some(Service { priority: one.priority, weight: one.weight, port: one.port, target })
}

fn address(record: &RData) -> Option<IpAddr> {
    match record {
        RData::A(ip) => Some(ip.0.into()),
        RData::AAAA(ip) => Some(ip.0.into()),
        _ => None,
    }
}

#[async_trait]
impl NameLookup for NameServers {
    async fn services(&self, name: &str) -> Result<Answer<Service>, String> {
        match self.0.srv_lookup(whole(name)).await {
            Ok(found) => answer(Ok(found.answers()), service),
            Err(e) => answer(Err(e), service),
        }
    }

    async fn addresses(&self, name: &str) -> Result<Answer<IpAddr>, String> {
        match self.0.lookup_ip(whole(name)).await {
            Ok(found) => answer(Ok(found.as_lookup().answers()), address),
            Err(e) => answer(Err(e), address),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_name_is_asked_for_whole() {
        assert_eq!(super::whole("sip.example.com"), "sip.example.com.");
        assert_eq!(super::whole("sip.example.com."), "sip.example.com.");
    }
}
