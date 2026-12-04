//! The node's local signalling addresses, each a home (ADR-0076): where a leg
//! lives, what it states of the node and where its messages leave from
//! (ADR-0077).

use super::{B2buaConfig, Front};

/// One local signalling address of the node, named so a call record and a
/// routing decision state it on every node serving the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Home {
    /// The name a leg's record and a route state the home by.
    pub name: String,
    /// The address every Via and Contact of a leg on this home states.
    pub ip: String,
    /// The port every Via and Contact of a leg on this home states.
    pub port: u16,
}

impl B2buaConfig {
    /// How many homes the node serves: [`Self::homes`]' count, one when it
    /// names none.
    pub fn home_count(&self) -> usize {
        self.homes.len().max(1)
    }

    /// The place among the node's homes of the home `name` names: the first
    /// for `None`, `None` for a name no home bears. The first home's name
    /// names the first.
    pub fn home_index(&self, name: Option<&str>) -> Option<u8> {
        let Some(name) = name else { return Some(0) };
        let index = self.homes.iter().position(|home| home.name == name)?;
        u8::try_from(index).ok()
    }

    /// The name a record states for a leg on the home at `index`: `None` for
    /// the first, so a node of one home writes no home; `None` too for an
    /// index past the node's homes, which [`Self::home_index`] never gives.
    pub fn home_name(&self, index: u8) -> Option<&str> {
        match index {
            0 => None,
            _ => self.homes.get(usize::from(index)).map(|home| home.name.as_str()),
        }
    }

    /// The `(ip, port)` a leg on the home `name` states in its Via and, alone,
    /// in its Contact: the node's own address for the first home and for a
    /// name no home bears, which no send leaves from ([`Self::home_index`]).
    pub fn home_address(&self, name: Option<&str>) -> (&str, u16) {
        match self.home_index(name).and_then(|index| self.homes.get(usize::from(index))) {
            Some(home) if name.is_some() => (&home.ip, home.port),
            _ => (&self.sip_local_ip, self.sip_local_port),
        }
    }

    /// Whether `(host, port)` is the address of one of the node's homes: a
    /// top Via naming it is one this node stated.
    pub fn is_home_address(&self, host: &str, port: u16) -> bool {
        self.home_at(host, port).is_some()
    }

    /// The place among the node's homes of the one at `(host, port)`: the
    /// first for the node's own address, `None` for an address no home has.
    /// A request whose top Via states it leaves from that home (RFC 3261
    /// §18.1.1).
    pub fn home_at(&self, host: &str, port: u16) -> Option<u8> {
        if (host, port) == (self.sip_local_ip.as_str(), self.sip_local_port) {
            return Some(0);
        }
        let place =
            self.homes.iter().position(|home| (host, port) == (home.ip.as_str(), home.port));
        place.and_then(|place| u8::try_from(place).ok())
    }

    /// Each check [`Self::homes`] fails, `out` taking one line per finding:
    /// the first home is the node's own address, the names are unique, the
    /// addresses distinct, and homes beyond the first serve a node alone,
    /// never one behind the front proxy, whose Contact names the proxy.
    pub(super) fn check_homes(&self, out: &mut Vec<String>) {
        let Some(first) = self.homes.first() else { return };
        if (first.ip.as_str(), first.port) != (self.sip_local_ip.as_str(), self.sip_local_port) {
            out.push(format!(
                "home {:?} at {}:{} is the first home, so it is the node's own address {}:{}",
                first.name, first.ip, first.port, self.sip_local_ip, self.sip_local_port
            ));
        }
        for (index, home) in self.homes.iter().enumerate() {
            let earlier = self.homes.iter().take(index);
            if let Some(twin) = earlier.clone().find(|other| other.name == home.name) {
                out.push(format!("home name {:?} names two homes", twin.name));
            }
            if let Some(twin) =
                earlier.clone().find(|other| (&other.ip, other.port) == (&home.ip, home.port))
            {
                out.push(format!(
                    "homes {:?} and {:?} share the address {}:{}: a home is one local address",
                    twin.name, home.name, home.ip, home.port
                ));
            }
        }
        if self.homes.len() > 256 {
            out.push(format!("{} homes: a node serves at most 256", self.homes.len()));
        }
        if self.homes.len() > 1 && self.front != Front::Standalone {
            out.push(
                "homes beyond the first behind the front proxy: every Contact names the proxy \
                 and every request reaches the node through it, so a leg cannot live on a home \
                 of its own"
                    .to_string(),
            );
        }
    }

    /// The homes' part of [`Self::validate`] alone: `Err` lists its findings,
    /// `; `-separated.
    pub fn validate_homes(&self) -> Result<(), String> {
        let mut out = Vec::new();
        self.check_homes(&mut out);
        if out.is_empty() {
            Ok(())
        } else {
            Err(out.join("; "))
        }
    }
}

#[cfg(test)]
#[path = "homes_tests.rs"]
mod tests;
