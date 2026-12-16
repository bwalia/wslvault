//! The client address that audit records carry.
//!
//! Handlers put the `X-Client-Ip` request header into audit records. It used to
//! arrive from the caller unchecked, so anyone could write any address into the
//! audit trail. [`set_client_ip`] now overwrites it on every request with an
//! address the service works out for itself:
//!
//! - the TCP peer, unless the peer is a trusted proxy (`VAULT_TRUSTED_PROXIES`);
//! - for a request from a trusted proxy, the right-most `X-Forwarded-For` entry
//!   that is not itself a trusted proxy. Each proxy appends the address it got
//!   the request from, so everything left of that entry was written by a host
//!   we do not trust.
//!
//! The peer comes from axum's `ConnectInfo`, so the router must be served with
//! `into_make_service_with_connect_info::<SocketAddr>()`. Without it the
//! header is removed and the record carries no address.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use ipnet::IpNet;

/// The header audit records are filled from.
pub const CLIENT_IP_HEADER: &str = "x-client-ip";

/// Comma-separated addresses or CIDRs of the proxies in front of a service.
pub const TRUSTED_PROXIES_ENV: &str = "VAULT_TRUSTED_PROXIES";

/// The proxies whose `X-Forwarded-For` is believed. Empty trusts none.
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Arc<[IpNet]>);

impl TrustedProxies {
    /// Reads [`TRUSTED_PROXIES_ENV`]. Unset or empty trusts no proxy.
    ///
    /// # Panics
    /// On an entry that is not an address or a CIDR: a startup configuration
    /// error.
    pub fn from_env() -> Self {
        Self::parse(&std::env::var(TRUSTED_PROXIES_ENV).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{TRUSTED_PROXIES_ENV}: {e}"))
    }

    pub fn parse(list: &str) -> Result<Self, String> {
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<IpNet>()
                    .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| format!("'{s}' is not an IP address or CIDR"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|nets| Self(nets.into()))
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|net| net.contains(&ip))
    }

    /// The client address of a request that arrived from `peer`.
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        if !self.trusts(client) {
            return client;
        }
        // Split bytes, not text: one non-UTF-8 entry must not hide the entries
        // the trusted hops appended to its right.
        let hops: Vec<&[u8]> = headers
            .get_all("x-forwarded-for")
            .iter()
            .flat_map(|v| v.as_bytes().split(|&b| b == b','))
            .collect();
        for hop in hops.into_iter().rev() {
            // Not an address (undecodable bytes included): we cannot tell who
            // wrote what lies beyond it, so the last trusted hop is the
            // furthest address we know.
            let Some(ip) = std::str::from_utf8(hop)
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            else {
                break;
            };
            client = ip.to_canonical();
            if !self.trusts(client) {
                break;
            }
        }
        client
    }
}

/// Overwrite [`CLIENT_IP_HEADER`] with the address [`TrustedProxies`] works
/// out, or remove it when the peer is unknown.
pub async fn set_client_ip(
    State(trusted): State<TrustedProxies>,
    mut req: Request,
    next: Next,
) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| trusted.client_ip(peer.ip(), req.headers()));
    match ip.and_then(|ip| HeaderValue::from_str(&ip.to_string()).ok()) {
        // `insert` replaces every value the caller sent.
        Some(value) => req.headers_mut().insert(CLIENT_IP_HEADER, value),
        None => req.headers_mut().remove(CLIENT_IP_HEADER),
    };
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    fn edge() -> TrustedProxies {
        TrustedProxies::parse("10.42.16.0/31, 192.0.2.10").unwrap()
    }

    #[test]
    fn an_untrusted_peer_is_the_client_whatever_it_forwards() {
        let h = xff(&["198.51.100.9"]);
        assert_eq!(edge().client_ip(ip("203.0.113.7"), &h), ip("203.0.113.7"));
        let none = TrustedProxies::default();
        assert_eq!(none.client_ip(ip("10.42.16.1"), &h), ip("10.42.16.1"));
    }

    /// The left-most entries are whatever the client sent; only the entry the
    /// trusted hop appended counts.
    #[test]
    fn a_trusted_hop_gives_the_entry_it_appended() {
        let h = xff(&["6.6.6.6, 198.51.100.9"]);
        assert_eq!(edge().client_ip(ip("10.42.16.1"), &h), ip("198.51.100.9"));
    }

    #[test]
    fn trusted_hops_are_skipped_right_to_left() {
        // Two header lines are one list, in order.
        let h = xff(&["6.6.6.6", "198.51.100.9, 192.0.2.10"]);
        assert_eq!(edge().client_ip(ip("10.42.16.0"), &h), ip("198.51.100.9"));
        // A line whose every entry is trusted leads on into the line before.
        let h = xff(&["198.51.100.9", "192.0.2.10"]);
        assert_eq!(edge().client_ip(ip("10.42.16.0"), &h), ip("198.51.100.9"));
    }

    #[test]
    fn when_every_hop_is_trusted_the_left_most_is_the_client() {
        let h = xff(&["192.0.2.10"]);
        assert_eq!(edge().client_ip(ip("10.42.16.1"), &h), ip("192.0.2.10"));
        assert_eq!(
            edge().client_ip(ip("10.42.16.1"), &HeaderMap::new()),
            ip("10.42.16.1")
        );
    }

    #[test]
    fn an_unparsable_hop_stops_the_walk() {
        let h = xff(&["198.51.100.9, junk, 192.0.2.10"]);
        assert_eq!(edge().client_ip(ip("10.42.16.1"), &h), ip("192.0.2.10"));
    }

    /// A byte that is not UTF-8 makes its own entry unreadable, not the line.
    #[test]
    fn an_undecodable_entry_stops_the_walk_where_it_is() {
        let mut h = HeaderMap::new();
        h.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff, 198.51.100.9").unwrap(),
        );
        assert_eq!(edge().client_ip(ip("10.42.16.1"), &h), ip("198.51.100.9"));
        let mut h = HeaderMap::new();
        h.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"198.51.100.9, \xff, 192.0.2.10").unwrap(),
        );
        assert_eq!(edge().client_ip(ip("10.42.16.1"), &h), ip("192.0.2.10"));
    }

    /// A dual-stack listener reports IPv4 peers as `::ffff:a.b.c.d`.
    #[test]
    fn mapped_ipv4_peers_match_ipv4_cidrs() {
        let h = xff(&["198.51.100.9"]);
        let peer = ip("::ffff:10.42.16.1");
        assert_eq!(edge().client_ip(peer, &h), ip("198.51.100.9"));
    }

    /// Forwarded entries are compared as the peer is: a trusted hop written
    /// as a mapped address is still skipped, and the client is recorded as IPv4.
    #[test]
    fn mapped_ipv4_hops_match_ipv4_cidrs() {
        let h = xff(&["198.51.100.9, ::ffff:10.42.16.1"]);
        assert_eq!(edge().client_ip(ip("10.42.16.0"), &h), ip("198.51.100.9"));
        let h = xff(&["::ffff:198.51.100.9"]);
        assert_eq!(edge().client_ip(ip("10.42.16.0"), &h), ip("198.51.100.9"));
    }

    #[test]
    fn the_list_takes_addresses_and_cidrs_and_rejects_anything_else() {
        assert!(TrustedProxies::parse("").unwrap().0.is_empty());
        assert_eq!(
            TrustedProxies::parse(" 10.0.0.0/8 ,::1,").unwrap().0.len(),
            2
        );
        assert!(TrustedProxies::parse("10.0.0.0/8,traefik").is_err());
    }

    /// A list the service cannot read stops it at startup rather than
    /// trusting no proxy, or every one.
    #[test]
    fn a_bad_list_in_the_environment_stops_the_service() {
        // No other test reads this variable.
        std::env::set_var(TRUSTED_PROXIES_ENV, "10.0.0.0/8,traefik");
        let started = std::panic::catch_unwind(TrustedProxies::from_env);
        std::env::remove_var(TRUSTED_PROXIES_ENV);
        let panic = started.expect_err("a bad entry must refuse to start");
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("'traefik'"), "{message}");
    }
}
