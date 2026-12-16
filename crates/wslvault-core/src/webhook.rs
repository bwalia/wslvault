//! Rotation webhook URLs.
//!
//! A tenant chooses its secret's webhook URL, and the lease-manager POSTs to
//! it from inside the cluster, so the URL is a server-side request forgery
//! vector: pointed at a pod, a node or the cloud metadata service, it would
//! have the vault call them. secret-engine checks a URL with
//! [`check_webhook_url`] when it is set; the lease-manager checks it again
//! before each call, and checks every address its name resolves to with
//! [`is_public`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use reqwest::Url;

/// The longest webhook URL accepted, in bytes.
pub const MAX_WEBHOOK_URL_LEN: usize = 2048;

/// Check a webhook URL: https, a host, port 443 (stated or not), no user name
/// or password, at most [`MAX_WEBHOOK_URL_LEN`] bytes, and no literal address
/// that is not public.
///
/// Only 443, because the cluster lets the lease-manager out on 443 alone (the
/// chart's webhook egress rule): a URL on another port would be accepted and
/// then fail on every try.
///
/// A host name is not resolved here: what it resolves to can change. The
/// caller checks the addresses when it connects.
pub fn check_webhook_url(raw: &str) -> Result<Url, String> {
    if raw.len() > MAX_WEBHOOK_URL_LEN {
        return Err(format!("is longer than {MAX_WEBHOOK_URL_LEN} bytes"));
    }
    let url = Url::parse(raw).map_err(|e| format!("is not a URL: {e}"))?;
    if url.scheme() != "https" {
        return Err("must use https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not carry a user name or password".into());
    }
    // `port()` is None for https's own, 443, whether stated or not.
    if let Some(port) = url.port() {
        return Err(format!("names port {port}: webhooks are sent to 443 only"));
    }
    let Some(host) = url.host_str() else {
        return Err("has no host".into());
    };
    // No domain: an IPv4 literal, or an IPv6 one in brackets.
    if url.domain().is_none() {
        let ip: IpAddr = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| format!("has an unreadable host {host}"))?;
        if !is_public(ip) {
            return Err(format!("names {ip}, which is not a public address"));
        }
    }
    Ok(url)
}

/// Whether a webhook may be sent to `ip`: a public unicast address, not
/// loopback, private, link-local (the cloud metadata service), shared
/// (CGNAT), multicast or reserved, nor an IPv6 address that embeds one.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

// The chart's lease-manager webhook egress rule excepts the same ranges
// (templates/networkpolicies.yaml): keep the two in step.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    match ip.octets() {
        [0, ..] => false,             // "this network", 0.0.0.0
        [100, 64..=127, ..] => false, // shared address space (CGNAT)
        [192, 0, 0, _] => false,      // IETF protocol assignments
        [198, 18..=19, ..] => false,  // benchmarking
        [240..=255, ..] => false,     // reserved, broadcast
        // 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16 (the cloud metadata
        // service), documentation, multicast.
        _ => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip.is_multicast())
        }
    }
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    // An IPv4 address carried in an IPv6 one is judged as that IPv4 address:
    // ::ffff:a.b.c.d (mapped), ::a.b.c.d (compatible, which takes in :: and
    // ::1), 64:ff9b::a.b.c.d (NAT64) and 2002:aabb:ccdd:: (6to4).
    if let Some(v4) = ip.to_ipv4() {
        return is_public_v4(v4);
    }
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match ip.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => is_public_v4(v4(hi, lo)),
        [0x2002, hi, lo, ..] => is_public_v4(v4(hi, lo)),
        // IETF protocol assignments, Teredo among them, and documentation.
        [0x2001, 0..=0x1ff, ..] | [0x2001, 0xdb8, ..] => false,
        // Global unicast only: refuses unique local fc00::/7 (AWS's metadata
        // fd00:ec2::254), link-local fe80::/10, multicast and the rest.
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses and whether they are public: one in each refused range, and
    /// those at its edges.
    #[rustfmt::skip]
    const CASES: &[(&str, bool)] = &[
            // IPv4
            ("8.8.8.8", true), ("1.1.1.1", true), ("100.63.255.255", true),
            ("100.128.0.0", true), ("172.15.255.255", true), ("172.32.0.0", true),
            ("192.0.1.1", true), ("198.17.255.255", true), ("198.20.0.0", true),
            ("223.255.255.255", true), ("169.253.255.255", true), ("11.0.0.1", true),
            ("0.0.0.0", false), ("0.1.2.3", false), ("10.0.0.1", false),
            ("100.64.0.1", false), ("100.127.255.255", false), ("100.100.100.200", false),
            ("127.0.0.1", false), ("127.255.255.254", false), ("169.254.169.254", false),
            ("169.254.0.1", false), ("172.16.0.1", false), ("172.31.255.255", false),
            ("192.0.0.8", false), ("192.0.2.1", false), ("192.168.1.1", false),
            ("198.18.0.1", false), ("198.19.255.255", false), ("198.51.100.1", false),
            ("203.0.113.1", false), ("224.0.0.1", false), ("239.255.255.255", false),
            ("240.0.0.1", false), ("255.255.255.255", false),
            // IPv6
            ("2606:4700::1111", true), ("2a00:1450::1", true), ("::ffff:8.8.8.8", true),
            ("64:ff9b::808:808", true), ("2002:808:808::1", true), ("2001:200::1", true),
            ("::", false), ("::1", false), ("::ffff:127.0.0.1", false),
            ("::ffff:169.254.169.254", false), ("::ffff:10.0.0.1", false),
            ("::169.254.169.254", false), ("64:ff9b::a9fe:a9fe", false),
            ("64:ff9b::7f00:1", false), ("64:ff9b:1::808:808", false),
            ("2002:a9fe:a9fe::1", false), ("2002:7f00:1::1", false), ("2001::1", false),
            ("2001:1ff::1", false), ("2001:db8::1", false), ("fc00::1", false),
            ("fd00:ec2::254", false), ("fe80::1", false), ("febf::1", false),
            ("fec0::1", false), ("ff02::1", false), ("100::1", false),
            ("4000::1", false), ("1fff::1", false),
    ];

    #[test]
    fn only_public_addresses_are_public() {
        for &(ip, public) in CASES {
            assert_eq!(is_public(ip.parse().unwrap()), public, "{ip}");
        }
    }

    #[test]
    fn only_https_urls_to_a_public_host_are_accepted() {
        let ok = [
            "https://example.com/hooks/rotate",
            "https://hooks.example.com:443/x?y=1",
            "https://8.8.8.8/hook",
            "https://[2606:4700::1111]/hook",
        ];
        for url in ok {
            assert!(check_webhook_url(url).is_ok(), "{url}");
        }
        let longest = format!(
            "https://example.com/{}",
            "a".repeat(MAX_WEBHOOK_URL_LEN - 20)
        );
        assert_eq!(longest.len(), MAX_WEBHOOK_URL_LEN);
        assert!(check_webhook_url(&longest).is_ok());

        let refused = [
            "http://example.com/hook",
            "HTTP://example.com/hook",
            "ftp://example.com/hook",
            "file:///etc/passwd",
            "example.com/hook",
            "https://",
            "https://user@example.com/hook",
            "https://user:pw@example.com/hook",
            "https://:pw@example.com/hook",
            "https://hooks.example.com:8443/x?y=1",
            "https://example.com:80/hook",
            "https://example.com:0/hook",
            "https://8.8.8.8:8443/hook",
            "https://[2606:4700::1111]:4443/hook",
            "https://127.0.0.1/hook",
            "https://0x7f.1/hook",
            "https://2130706433/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/hook",
            "https://[::1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "https://[fd00:ec2::254]/hook",
            "not a url",
            "",
        ];
        for url in refused {
            assert!(check_webhook_url(url).is_err(), "{url}");
        }
        assert!(check_webhook_url(&format!("{longest}a")).is_err());
    }

    /// The chart's lease-manager webhook egress rule has one peer, every
    /// address but its except list, on 443 alone; and the except list holds
    /// the IPv4 addresses `is_public` refuses, and no others: each excepted
    /// range's edges and the addresses just past them, and every IPv4 address
    /// in [`CASES`], are excepted exactly when refused.
    #[test]
    fn the_egress_rule_excepts_what_is_not_public() {
        let chart = include_str!("../../../deploy/helm/wslvault/templates/networkpolicies.yaml");
        let parts: Vec<&str> = chart.split("-lease-manager-webhook-egress").collect();
        assert_eq!(parts.len(), 2, "the rule is not in the chart");
        let rule = parts[1].split("{{- end }}").next().unwrap();
        let (_, egress) = rule.split_once("egress:").expect("no egress");
        let (peers, ports) = egress.split_once("ports:").expect("no ports");
        let lines = |text: &str| -> Vec<String> {
            let lines = text.lines().map(|l| l.split('#').next().unwrap().trim());
            lines.filter(|l| !l.is_empty()).map(str::to_owned).collect()
        };
        assert_eq!(lines(ports), ["- port: 443", "protocol: TCP"]);
        let peers = lines(peers);
        let at = peers
            .iter()
            .position(|l| l == "except:")
            .expect("no except");
        assert_eq!(peers[..at], ["- to:", "- ipBlock:", "cidr: 0.0.0.0/0"]);
        // Every line after `except:` is a range: another peer would not be.
        let except: Vec<(u32, u32)> = peers[at + 1..]
            .iter()
            .map(|l| {
                let range = l.strip_prefix("- ").and_then(|r| r.split_once('/'));
                let (ip, len) = range.unwrap_or_else(|| panic!("not a range: {l}"));
                let ip: Ipv4Addr = ip.parse().unwrap();
                let mask = u32::MAX.checked_shl(32 - len.parse::<u32>().unwrap());
                (u32::from(ip), mask.unwrap_or(0))
            })
            .collect();
        assert!(except.len() > 10, "{except:?}");
        let mut probes: Vec<u32> = CASES
            .iter()
            .filter_map(|(ip, _)| ip.parse::<Ipv4Addr>().ok().map(u32::from))
            .collect();
        for &(net, mask) in &except {
            let last = net | !mask;
            probes.extend([net, last, net.wrapping_sub(1), last.wrapping_add(1)]);
        }
        for ip in probes {
            let excepted = except.iter().any(|&(net, mask)| ip & mask == net);
            let ip = Ipv4Addr::from(ip);
            assert_eq!(excepted, !is_public_v4(ip), "{ip}");
        }
    }
}
