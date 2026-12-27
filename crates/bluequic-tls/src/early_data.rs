//! When a server's limits allow 0-RTT (RFC 9000 §7.4.1, RFC 9001 §4.6.3).
//!
//! A client that sends 0-RTT keeps to the limits of the connection its ticket
//! is from, so a server that has lowered one since must refuse. The server
//! stores its transport parameters with the ticket and compares them when it
//! returns.

use alloc::vec::Vec;

use bluequic_core::{Side, TransportParameters};

/// The format of [`stored`], to refuse what another version stored.
const FORMAT: u8 = 1;

/// The server's parameters in the form that goes into a ticket.
///
/// Parameters that [`TransportParameters`] does not know are not in it. An
/// extension whose limit 0-RTT relies on, such as RFC 9221, has to be added
/// there first.
pub(crate) fn stored(params: &TransportParameters) -> Option<Vec<u8>> {
    let encoded = params.remembered_for_zero_rtt().encode(Side::Server).ok()?;
    let mut out = Vec::with_capacity(1 + encoded.len());
    out.push(FORMAT);
    out.extend_from_slice(&encoded);
    Some(out)
}

/// Whether a server with `params` can accept 0-RTT with a ticket that holds
/// `stored`. False if that is not from [`stored`].
pub(crate) fn permitted(params: &TransportParameters, stored: &[u8]) -> bool {
    match stored.split_first() {
        Some((&FORMAT, remembered)) => TransportParameters::decode(Side::Server, remembered)
            .is_ok_and(|remembered| params.permits_zero_rtt_under(&remembered)),
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn params(max_data: u64) -> TransportParameters {
        let mut params = TransportParameters::default();
        params.initial_max_data = max_data;
        params
    }

    #[test]
    fn a_limit_may_rise_but_not_fall() {
        let ticket = stored(&params(1000)).unwrap();
        assert!(permitted(&params(1000), &ticket));
        assert!(permitted(&params(1001), &ticket));
        assert!(!permitted(&params(999), &ticket));
    }

    #[test]
    fn foreign_resumption_data_permits_nothing() {
        let ticket = stored(&params(1000)).unwrap();
        let params = params(u64::MAX >> 2);
        assert!(permitted(&params, &ticket));
        assert!(!permitted(&params, &[]));
        assert!(!permitted(&params, &ticket[1..]));
        assert!(!permitted(&params, &ticket[..ticket.len() - 1]));
    }
}
