//! Wake-on-LAN fast lane: build a standard magic packet and send it from the
//! agent's own on-link interface. The center sends only `{mac, ip, port}`
//! (plus an optional broadcast override), so the agent computes the directed
//! broadcast from its live interface table and cannot be turned into a generic
//! UDP sender.

use std::net::{Ipv4Addr, SocketAddrV4};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::wire::SelfInterface;

/// Command payload (double-encoded JSON inside agent_commands.payload).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct WakeCommand {
    #[serde(default)]
    pub device_id: i64,
    pub mac: String,
    pub ip: String,
    #[serde(default = "default_wake_port")]
    pub port: u16,
    #[serde(default = "default_wake_repeat")]
    pub repeat: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast: Option<String>,
}

fn default_wake_repeat() -> u32 {
    3
}

fn default_wake_port() -> u16 {
    9
}

/// Completion payload: what the agent actually sent and from where.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WakeResult {
    pub sent: u32,
    pub interface: String,
    pub broadcast: String,
    pub port: u16,
}

const WAKE_GAP_MS: u64 = 100;

/// Parse a colon- or hyphen-separated 6-byte unicast MAC. Reject multicast,
/// all-zero and all-FF addresses (never a wake target).
pub fn parse_mac(raw: &str) -> Result<[u8; 6], String> {
    let cleaned = raw.trim().replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid mac {raw:?}: expected 6 octets"));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid mac {raw:?}"))?;
    }
    if mac[0] & 1 != 0 {
        return Err(format!("invalid mac {raw:?}: multicast/broadcast"));
    }
    if mac.iter().all(|b| *b == 0) || mac.iter().all(|b| *b == 0xff) {
        return Err(format!("invalid mac {raw:?}: not a usable unicast"));
    }
    Ok(mac)
}

/// Standard 102-byte magic packet: 6 × 0xFF + the MAC repeated 16 times.
pub fn magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(6 + 16 * 6);
    pkt.extend_from_slice(&[0xff; 6]);
    for _ in 0..16 {
        pkt.extend_from_slice(&mac);
    }
    pkt
}

/// Resolve the on-link interface (from the supplied snapshot) and its directed
/// broadcast. Pure function so the table-driven tests do not touch the host.
pub fn on_link_broadcast(
    ip: Ipv4Addr,
    interfaces: &[SelfInterface],
    override_bcast: Option<&str>,
) -> Result<(String, Ipv4Addr), String> {
    let mut best: Option<(bool, String, Ipv4Addr)> = None;
    for iface in interfaces {
        let Ok(net) = iface.cidr.parse::<Ipv4Net>() else { continue };
        if !net.contains(&ip) || net.prefix_len() >= 31 {
            continue;
        }
        let bcast = net.broadcast();
        let candidate = (iface.primary, iface.name.clone(), bcast);
        if best.as_ref().map(|b| !b.0 && candidate.0).unwrap_or(true) {
            best = Some(candidate);
        }
    }
    if let Some(raw) = override_bcast.map(str::trim).filter(|s| !s.is_empty()) {
        let want: Ipv4Addr = raw.parse().map_err(|_| format!("invalid broadcast override {raw:?}"))?;
        let allowed = want == Ipv4Addr::BROADCAST
            || interfaces.iter().any(|iface| {
                iface.cidr.parse::<Ipv4Net>().map(|net| net.broadcast()).ok() == Some(want)
            });
        if !allowed {
            return Err(format!(
                "broadcast override {want} is not a broadcast address of any local interface"
            ));
        }
        let name = best.map(|b| b.1).unwrap_or_default();
        return Ok((name, want));
    }
    best.map(|(_, name, bcast)| (name, bcast))
        .ok_or_else(|| format!("target {ip} is not on any local LAN interface"))
}

/// Send the magic packet from the agent. The kernel routes the directed
/// broadcast to the connected subnet; `set_broadcast` is required by
/// Linux/Windows (EACCES otherwise).
pub async fn run_wake(cmd: &WakeCommand) -> Result<WakeResult, String> {
    let mac = parse_mac(&cmd.mac)?;
    let ip: Ipv4Addr = cmd.ip.trim().parse().map_err(|_| format!("invalid ip {:?}", cmd.ip))?;
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return Err(format!("refusing wake target {ip}"));
    }
    let ifaces = crate::selfnet::detect_self_networks();
    let (interface, broadcast) = on_link_broadcast(ip, &ifaces, cmd.broadcast.as_deref())?;
    let port = if cmd.port == 0 { 9 } else { cmd.port };
    let pkt = magic_packet(mac);

    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("bind wake socket: {e}"))?;
    sock.set_broadcast(true).map_err(|e| format!("enable broadcast: {e}"))?;
    // Center-configured repeat count, clamped so a bad payload cannot turn a
    // wake into a broadcast storm.
    let repeat = cmd.repeat.clamp(1, 10);
    let dst = SocketAddrV4::new(broadcast, port);
    for i in 0..repeat {
        sock.send_to(&pkt, dst)
            .await
            .map_err(|e| format!("send magic packet to {dst}: {e}"))?;
        if i + 1 < repeat {
            tokio::time::sleep(std::time::Duration::from_millis(WAKE_GAP_MS)).await;
        }
    }
    Ok(WakeResult {
        sent: repeat,
        interface,
        broadcast: broadcast.to_string(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, cidr: &str, primary: bool) -> SelfInterface {
        SelfInterface { name: name.into(), cidr: cidr.into(), primary }
    }

    #[test]
    fn packet_is_standard_shape() {
        let pkt = magic_packet([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xff; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        }
    }

    #[test]
    fn parse_mac_accepts_colon_and_hyphen() {
        assert_eq!(parse_mac("00:11:22:33:44:55").unwrap(), [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(parse_mac("00-11-22-33-44-55").unwrap(), [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(parse_mac("01:11:22:33:44:55").is_err(), "multicast bit");
        assert!(parse_mac("00:11:22:33:44").is_err());
    }

    #[test]
    fn on_link_picks_the_containing_subnet_and_broadcast() {
        let ifaces = vec![
            iface("eth0", "192.168.1.0/24", true),
            iface("eth1", "10.0.0.0/24", false),
        ];
        let (name, bcast) = on_link_broadcast("10.0.0.42".parse().unwrap(), &ifaces, None).unwrap();
        assert_eq!(name, "eth1");
        assert_eq!(bcast.to_string(), "10.0.0.255");
    }

    #[test]
    fn on_link_rejects_off_link_target() {
        let ifaces = vec![iface("eth0", "192.168.1.0/24", true)];
        assert!(on_link_broadcast("192.168.2.5".parse().unwrap(), &ifaces, None).is_err());
    }

    #[test]
    fn override_must_match_a_local_broadcast() {
        let ifaces = vec![iface("eth0", "192.168.1.0/24", true)];
        assert!(on_link_broadcast("192.168.1.5".parse().unwrap(), &ifaces, Some("192.168.1.255")).is_ok());
        assert!(on_link_broadcast("192.168.1.5".parse().unwrap(), &ifaces, Some("10.0.0.255")).is_err());
    }
}
