//! What the parties of a cell that plays its signalling alone state of their
//! media: the profile and the keys of their ends of the lane, as where it is
//! played, and what is wrong with the system's. No socket stands behind them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pivot_interpreter::{Booking, Carrier, DescribesLegs, Dir, LegTap};
use pivot_schema::bundle::Failure;
use sip_clock::Clock;
use sip_message::sdp_stream::first_audio_stream;
use sip_message::sniff;

use super::declined::{refuses, Declined};
use super::secure::{key_refused, Ends, LegSrtp};

struct Leg {
    ends: Ends,
    declined: Mutex<Declined>,
}

impl Leg {
    fn declined(&self) -> MutexGuard<'_, Declined> {
        self.declined.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The legs of a cell whose media is not played.
#[derive(Clone)]
pub struct Unplayed(Arc<Legs>);

struct Legs(BTreeMap<String, Leg>);

impl Unplayed {
    /// The legs named in `srtp`, each with the SRTP of its party where it has
    /// one; `stored`, the descriptions each sends as they are stored, are the
    /// case's own.
    pub fn new(
        srtp: BTreeMap<String, Option<LegSrtp>>,
        stored: &BTreeMap<String, Vec<Vec<u8>>>,
        clock: &Clock,
    ) -> Self {
        let leg = |(name, srtp): (String, Option<LegSrtp>)| {
            let mut declined = Declined::new(srtp.is_some());
            let stored = stored.get(&name).into_iter().flatten();
            stored.filter(|own| refuses(own)).for_each(|own| declined.is_of_case(own));
            let ends = Ends::of(&name, srtp, clock);
            (name, Leg { ends, declined: Mutex::new(declined) })
        };
        Self(Arc::new(Legs(srtp.into_iter().map(leg).collect())))
    }

    /// `booking`, each leg's descriptions stating its media.
    pub fn booking(&self, booking: Booking) -> Booking {
        booking.described_by(self.0.clone())
    }

    /// The tap the interpreter's recording tells.
    pub fn tap(&self) -> Arc<dyn LegTap> {
        self.0.clone()
    }

    /// What fails the cell of the system's descriptions.
    pub fn failures(&self) -> Vec<Failure> {
        let of = |(name, leg): (&String, &Leg)| {
            let srtp = leg.ends.figures();
            let faults = srtp.as_ref().map(|srtp| srtp.faults.as_slice()).unwrap_or_default();
            key_refused(name, faults, leg.declined().faults())
        };
        self.0 .0.iter().flat_map(of).collect()
    }
}

impl DescribesLegs for Legs {
    fn described(&self, leg: &str, carrier: Carrier<'_>, sdp: String) -> String {
        let Some(leg) = self.0.get(leg) else { return sdp };
        let described = leg.ends.described(carrier, &sdp);
        if refuses(sdp.as_bytes()) {
            leg.declined().is_of_case(described.as_bytes());
        }
        described
    }
}

impl LegTap for Legs {
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]) {
        let Some(leg) = self.0.get(leg) else { return };
        leg.ends.crosses(dir, wire);
        let stream = sniff::session_description(wire).and_then(first_audio_stream);
        match (dir, stream) {
            (Dir::In, _) => leg.declined().heard(wire),
            (Dir::Out, Some(stream)) => drop(leg.declined().said(wire, stream)),
            (Dir::Out, None) => {}
        }
    }

    fn step(&self, _leg: &str, _step: &str) {}
}
