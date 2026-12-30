//! The stock front proxy, holding the connections of its peers.

use std::path::Path;
use std::sync::Arc;

use sip_clock::Clock;
use sip_proxy::ProxyAddr;
use sip_proxy_runner::outside::{Links, OutsideFace, OutsideFaces};
use sip_tls::{Authority, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};

use crate::settings::{self, Lookup, Outside};

/// The outside faces `lookup` states. No peer is held to a rate: the lab's load is one
/// or two of them.
pub fn faces(lookup: Lookup<'_>, clock: &Clock) -> Result<OutsideFaces, String> {
    let mut faces = OutsideFaces::linked(Links::from(settings::links_from(lookup)?)).unlimited();
    for outside in settings::outsides(lookup)? {
        let face = if outside.is_secured() {
            let tls = tls(&settings::tls_dir(lookup)?, &outside, settings::peers(lookup), clock)?;
            OutsideFace::over_tls(outside.address, Arc::new(tls))
                .advertised_as(ProxyAddr::new(&outside.name, outside.address.port()))
        } else {
            OutsideFace::over_tcp(outside.address)
        };
        faces = faces.with(face);
    }
    Ok(faces)
}

fn tls(dir: &Path, outside: &Outside, peers: Vec<String>, clock: &Clock) -> Result<Tls, String> {
    let file = |name: String| {
        let path = dir.join(name);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let name = &outside.name;
    let authority = Authority::from_pem("lab", &file("ca.pem".to_string())?);
    let own =
        OwnCertificate::from_pem(&file(format!("{name}.pem"))?, &file(format!("{name}.key"))?);
    let named = |pattern| PeerEntry { pattern, authority: None, peer: None };
    let settings = TlsSettings::new(
        own.map_err(|e| e.to_string())?,
        vec![name.clone()],
        vec![authority.map_err(|e| e.to_string())?],
        Arc::new(NamedPeers::new(peers.into_iter().map(named).collect())),
    );
    Tls::new(&settings, clock.clone()).map_err(|e| e.to_string())
}
