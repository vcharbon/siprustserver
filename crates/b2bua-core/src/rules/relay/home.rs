//! The home a leg lives on (ADR-0080): the caller's leg on the one its INVITE
//! arrived on, a dialled leg on the one its route names.

use call::Call;

use crate::config::B2buaConfig;

/// The home `call`'s leg `leg_id` lives on, as its record names it; `None`,
/// the first home, for a leg the call does not hold.
pub fn leg_home<'a>(call: &'a Call, leg_id: &str) -> Option<&'a str> {
    call::helpers::find_leg(call, leg_id)?.home.as_deref()
}

/// A route names a home the node does not serve: no leg is dialled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownHome(pub String);

/// The home a leg `call` dials toward a destination that states `stated`
/// lives on, as the leg's record states it: the caller's leg's home when the
/// destination states none, `None` for the first.
pub fn dialled_home(
    config: &B2buaConfig,
    call: &Call,
    stated: Option<&str>,
) -> Result<Option<String>, UnknownHome> {
    let named = stated.or(call.a_leg.home.as_deref());
    let index =
        config.home_index(named).ok_or_else(|| UnknownHome(named.unwrap_or_default().into()))?;
    Ok(config.home_name(index).map(str::to_string))
}

/// The home a transfer target is dialled on, as a route names it: the one
/// its REFER decision's destination states, `stated`, else `referrer`'s, the
/// home of the leg the REFER arrived on (`None` the first); the first home by
/// its name, so it holds whatever home the caller's leg lives on (`None` on a
/// node that names no home).
pub fn transfer_home(
    config: &B2buaConfig,
    stated: Option<&str>,
    referrer: Option<&str>,
) -> Result<Option<String>, UnknownHome> {
    let named = stated.or(referrer);
    let index =
        config.home_index(named).ok_or_else(|| UnknownHome(named.unwrap_or_default().into()))?;
    Ok(config.homes.get(usize::from(index)).map(|home| home.name.clone()))
}
