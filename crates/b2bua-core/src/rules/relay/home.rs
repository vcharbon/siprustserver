//! The home a leg lives on (ADR-0080): the caller's leg on the one its INVITE
//! arrived on, a dialled leg on the one its route names, by its name or by the
//! transport it states.

use call::Call;
use sip_message::Transport;

use crate::config::B2buaConfig;

/// The home `call`'s leg `leg_id` lives on, as its record names it; `None`,
/// the first home, for a leg the call does not hold.
pub fn leg_home<'a>(call: &'a Call, leg_id: &str) -> Option<&'a str> {
    call::helpers::find_leg(call, leg_id)?.home.as_deref()
}

/// A route names a home the node does not serve: no leg is dialled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownHome(pub String);

/// What a destination states of the home its leg is dialled from.
#[derive(Clone, Copy, Debug, Default)]
pub struct StatedHome<'a> {
    pub name: Option<&'a str>,
    /// The transport's name.
    pub transport: Option<&'a str>,
    /// The authenticated peer it is for (ADR-0087).
    pub peer: Option<&'a str>,
}

impl StatedHome<'_> {
    /// The peer the leg dialled is with, as its record names it: in small letters,
    /// as the connection of that peer names it.
    pub fn leg_peer(self) -> Option<call::LegPeer> {
        self.peer.map(|name| call::LegPeer::named(name.to_ascii_lowercase()))
    }

    /// [`home_place`](Self::home_place), refused for a named peer where the node
    /// would dial another in its place ([`B2buaConfig::knows_peers_at`]), and for none
    /// where the node cannot tell whom it would dial
    /// ([`B2buaConfig::needs_a_named_peer_at`]).
    fn place(self, config: &B2buaConfig, from: Option<&str>) -> Result<u8, UnknownHome> {
        let place = self.home_place(config, from)?;
        match self.peer {
            Some(peer) if !config.knows_peers_at(place) => {
                Err(UnknownHome(format!("that knows the peer {peer}")))
            }
            None if config.needs_a_named_peer_at(place) => {
                Err(UnknownHome("over TLS to a peer it does not name".into()))
            }
            _ => Ok(place),
        }
    }

    /// The home the leg is dialled from, by its place, `from` being the leg
    /// the destination answers. A name is that home, over the transport stated
    /// with it if any. A transport is the home over it at the address of
    /// `from`'s. With neither, that is TLS for a named peer, else UDP, or
    /// `from`'s home where the node serves no UDP at that address.
    fn home_place(self, config: &B2buaConfig, from: Option<&str>) -> Result<u8, UnknownHome> {
        let unknown = |stated: &str| UnknownHome(stated.to_string());
        let transport = self.transport.map(|t| t.parse::<Transport>().map_err(|_| unknown(t)));
        let transport = transport.transpose()?;
        if let Some(name) = self.name {
            let index = config.home_index(Some(name)).ok_or_else(|| unknown(name))?;
            let over = config.home_transport(Some(name));
            let agrees = transport.is_none_or(|transport| transport == over);
            return if agrees { Ok(index) } else { Err(unknown(&format!("{name} over {over}"))) };
        }
        let transport = transport.or_else(|| self.peer.map(|_| Transport::Tls));
        let own = config.home_index(from).ok_or_else(|| unknown(from.unwrap_or_default()))?;
        match transport {
            Some(transport) => config
                .home_over(transport, from)
                .ok_or_else(|| unknown(&format!("over {transport}"))),
            None => Ok(config.home_over(Transport::Udp, from).unwrap_or(own)),
        }
    }
}

/// The home a leg `call` dials toward a destination that states `stated`
/// lives on, as the leg's record states it, `None` for the first.
pub fn dialled_home(
    config: &B2buaConfig,
    call: &Call,
    stated: StatedHome<'_>,
) -> Result<Option<String>, UnknownHome> {
    let place = stated.place(config, call.a_leg.home.as_deref())?;
    Ok(config.home_name(place).map(str::to_string))
}

/// The home a leg is dialled from, by its name, for a destination that states
/// `stated` in answer to the leg on `from`; the first home by its name too,
/// so it holds whatever home the caller's leg lives on. `None` on a node that
/// names no home.
pub fn named_home(
    config: &B2buaConfig,
    stated: StatedHome<'_>,
    from: Option<&str>,
) -> Result<Option<String>, UnknownHome> {
    let place = stated.place(config, from)?;
    Ok(config.homes.get(usize::from(place)).map(|home| home.name.clone()))
}
