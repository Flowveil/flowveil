// Licensed under the Apache License, Version 2.0.

//! Passive correlation only. A listener on the sampled peer address cannot
//! establish connection direction, traffic contents or a relay destination.
use super::*;
use std::net::SocketAddr;

#[derive(Clone, Serialize, Debug, PartialEq)]
pub(super) struct Listener {
    pid: u32,
    name: String,
    wildcard: bool,
}

pub(super) type Listeners = BTreeMap<String, Listener>;

pub(super) fn observe(peers: &Entries, limit: usize) -> Listeners {
    let local: BTreeMap<_, _> = peers
        .iter()
        .filter_map(|(_, peer)| {
            let addr = peer.parse::<SocketAddr>().ok()?;
            (addr.ip().is_loopback() && addr.port() != 0).then_some((peer.as_str(), addr))
        })
        .collect();
    let ports: BTreeSet<_> = local.values().map(SocketAddr::port).collect();
    if ports.is_empty() || ports.len() > 64 {
        return Listeners::new();
    }
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let uid = rustix::process::geteuid().as_raw().to_string();
    let Ok((bytes, false)) = output(
        Command::new("/usr/sbin/lsof").args([
            "-nP",
            "-a",
            "-u",
            &uid,
            &format!("-iTCP:{ports}"),
            "-sTCP:LISTEN",
            "-F0pcftn",
        ]),
        limit.min(256 * 1024),
    ) else {
        return Listeners::new();
    };
    correlate(&bytes, &local)
}

fn correlate(bytes: &[u8], local: &BTreeMap<&str, SocketAddr>) -> Listeners {
    let mut candidates: BTreeMap<SocketAddr, Option<Listener>> = BTreeMap::new();
    let mut owner = None;
    let Ok(data) = std::str::from_utf8(bytes) else {
        return Listeners::new();
    };
    for record in data.split("\0\n") {
        let mut fields = record.split('\0');
        let Some(first) = fields.next() else { continue };
        if let Some(id) = first.strip_prefix('p') {
            owner = id.parse::<u32>().ok().zip(fields.find_map(|x| {
                x.strip_prefix('c')
                    .filter(|n| !n.is_empty() && n.len() <= 256)
            }));
            continue;
        }
        let Some((pid, name)) = owner else { continue };
        if !first.starts_with('f') {
            continue;
        }
        let Some(family) = fields.clone().find_map(|x| x.strip_prefix('t')) else {
            continue;
        };
        let Some(endpoint) = fields.find_map(|x| x.strip_prefix('n')) else {
            continue;
        };
        let addr = match endpoint.strip_prefix("*:") {
            Some(port) => port.parse::<u16>().ok().map(|p| match family {
                "IPv4" => SocketAddr::from(([0; 4], p)),
                _ => SocketAddr::from(([0; 8], p)),
            }),
            None => endpoint.parse().ok(),
        };
        let Some(addr) = addr else { continue };
        if !matches!(
            (family, addr),
            ("IPv4", SocketAddr::V4(_)) | ("IPv6", SocketAddr::V6(_))
        ) {
            continue;
        }
        let listener = Listener {
            pid,
            name: name.into(),
            wildcard: addr.ip().is_unspecified(),
        };
        candidates
            .entry(addr)
            .and_modify(|value| {
                if value.as_ref() != Some(&listener) {
                    *value = None
                }
            })
            .or_insert(Some(listener));
    }
    local
        .iter()
        .filter_map(|(&peer, addr)| {
            let any = if addr.is_ipv4() {
                SocketAddr::from(([0; 4], addr.port()))
            } else {
                SocketAddr::from(([0; 8], addr.port()))
            };
            // A shared port with multiple possible owners is unresolved.
            let found = match (candidates.get(addr), candidates.get(&any)) {
                (Some(Some(a)), Some(Some(b))) if a.pid == b.pid => a,
                (Some(Some(a)), None) | (None, Some(Some(a))) => a,
                _ => return None,
            };
            Some((peer.to_owned(), found.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn listener_evidence_requires_address_family_port_and_unique_owner() {
        let peers = BTreeMap::from(
            [
                "127.0.0.1:7890",
                "[::1]:7890",
                "127.0.0.2:7890",
                "127.0.0.1:7000",
            ]
            .map(|p| (p, p.parse().unwrap())),
        );
        let sample =
            "p9\0cClashX\0\nf4\0tIPv4\0n127.0.0.1:7890\0\np10\0cOther\0\nf5\0tIPv6\0n*:7890\0\n";
        let names = correlate(sample.as_bytes(), &peers);
        assert_eq!(names.len(), 2);
        assert_eq!(names["127.0.0.1:7890"].name, "ClashX");
        assert!(names["[::1]:7890"].wildcard);
        let conflict = format!("{sample}p11\0cOther\0\nf6\0tIPv4\0n*:7890\0\n");
        assert!(!correlate(conflict.as_bytes(), &peers).contains_key("127.0.0.1:7890"));
    }
}
