use igd_next::{
    aio::tokio::{search_gateway, Tokio},
    aio::Gateway,
    PortMappingProtocol, SearchOptions,
};
use rand::RngCore;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::net::UdpSocket;

pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
];

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub struct UpnpLease {
    gateway: Gateway<Tokio>,
    local_v4: Ipv4Addr,
    external_port: u16,
    description: String,
    pub external_addr: SocketAddr,
}

impl UpnpLease {
    pub async fn try_map_udp(
        local_ip: IpAddr,
        local_port: u16,
        description: &str,
        lease_secs: u32,
    ) -> Option<Self> {
        let local_v4 = match local_ip {
            IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => ip,
            _ => return None,
        };
        let opts = SearchOptions {
            timeout: Some(Duration::from_secs(2)),
            ..Default::default()
        };
        let gateway = search_gateway(opts).await.ok()?;
        let ext_ip = gateway.get_external_ip().await.ok()?;
        gateway
            .add_port(
                PortMappingProtocol::UDP,
                local_port,
                SocketAddr::new(IpAddr::V4(local_v4), local_port),
                lease_secs,
                description,
            )
            .await
            .ok()?;
        Some(Self {
            gateway,
            local_v4,
            external_port: local_port,
            description: description.to_owned(),
            external_addr: SocketAddr::new(ext_ip, local_port),
        })
    }

    pub async fn renew(&self, lease_secs: u32) -> bool {
        self.gateway
            .add_port(
                PortMappingProtocol::UDP,
                self.external_port,
                SocketAddr::new(IpAddr::V4(self.local_v4), self.external_port),
                lease_secs,
                &self.description,
            )
            .await
            .is_ok()
    }

    pub async fn unmap(self) {
        let _ = self
            .gateway
            .remove_port(PortMappingProtocol::UDP, self.external_port)
            .await;
    }
}

#[derive(Clone, Debug, Default)]
pub struct NatReport {
    pub upnp_addr: Option<SocketAddr>,
    pub stun_addr: Option<SocketAddr>,
    pub local_addrs: Vec<SocketAddr>,
}

impl NatReport {
    pub fn collect_endpoints(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for candidate in self
            .upnp_addr
            .into_iter()
            .chain(self.stun_addr)
            .chain(self.local_addrs.iter().copied())
        {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
        out
    }
}

pub fn detect_primary_lan_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

pub fn detect_primary_ipv6() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

pub fn detect_local_endpoints(bound_port: u16) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    if let Some(v4) = detect_primary_lan_ip() {
        addrs.push(SocketAddr::new(v4, bound_port));
    }
    if let Some(v6) = detect_primary_ipv6() {
        addrs.push(SocketAddr::new(v6, bound_port));
    }
    if addrs.is_empty() {
        addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_port));
    }
    addrs
}

pub async fn discover_public_addr_via_stun(
    sock: &UdpSocket,
    timeout: Duration,
) -> Option<SocketAddr> {
    for server in DEFAULT_STUN_SERVERS {
        let Ok(mut resolved) = tokio::net::lookup_host(server).await else {
            continue;
        };
        let Some(target) = resolved.find(|addr| addr.is_ipv4()) else {
            continue;
        };
        if let Some(mapped) = probe_stun_server(sock, target, timeout).await {
            return Some(mapped);
        }
    }
    None
}

pub async fn resolve_stun_targets() -> Vec<SocketAddr> {
    let mut targets = Vec::new();
    for server in DEFAULT_STUN_SERVERS.iter().take(2) {
        if let Ok(mut resolved) = tokio::net::lookup_host(server).await {
            if let Some(target) = resolved.find(|addr| addr.is_ipv4()) {
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
    }
    targets
}

pub async fn send_stun_probes_to(sock: &UdpSocket, targets: &[SocketAddr]) -> Vec<[u8; 12]> {
    let mut txns = Vec::with_capacity(targets.len());
    for &target in targets {
        let mut txn_id = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txn_id);
        let req = build_stun_binding_request(&txn_id);
        if sock.send_to(&req, target).await.is_ok() {
            txns.push(txn_id);
        }
    }
    txns
}

pub async fn send_stun_probe_requests(sock: &UdpSocket) -> Vec<[u8; 12]> {
    let targets = resolve_stun_targets().await;
    send_stun_probes_to(sock, &targets).await
}

async fn probe_stun_server(
    sock: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Option<SocketAddr> {
    let mut txn_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut txn_id);
    let req = build_stun_binding_request(&txn_id);
    sock.send_to(&req, server).await.ok()?;

    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let Ok(Ok((len, from))) =
            tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await
        else {
            return None;
        };
        if from != server {
            continue;
        }
        if let Some(addr) = parse_stun_binding_response(&buf[..len], &txn_id) {
            return Some(addr);
        }
    }
}

pub fn build_stun_binding_request(txn_id: &[u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(txn_id);
    out
}

pub fn parse_stun_binding_response(packet: &[u8], expected_txn: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let magic = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if msg_type != STUN_BINDING_RESPONSE
        || magic != STUN_MAGIC_COOKIE
        || &packet[8..20] != expected_txn
        || packet.len() < 20 + msg_len
    {
        return None;
    }

    let attrs = &packet[20..20 + msg_len];
    let mut pos = 0;
    let mut fallback_mapped = None;
    while pos + 4 <= attrs.len() {
        let attr_type = u16::from_be_bytes([attrs[pos], attrs[pos + 1]]);
        let attr_len = u16::from_be_bytes([attrs[pos + 2], attrs[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > attrs.len() {
            break;
        }
        let val = &attrs[pos..pos + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = decode_stun_addr(val, expected_txn, true) {
                    return Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                fallback_mapped = decode_stun_addr(val, expected_txn, false);
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    fallback_mapped
}

fn decode_stun_addr(val: &[u8], txn_id: &[u8; 12], xor: bool) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };

    match family {
        0x01 if val.len() >= 8 => {
            let mut ip_bytes = [val[4], val[5], val[6], val[7]];
            if xor {
                let magic = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip_bytes[i] ^= magic[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_bytes)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&val[4..20]);
            if xor {
                let magic = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip_bytes[i] ^= magic[i];
                }
                for i in 0..12 {
                    ip_bytes[4 + i] ^= txn_id[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(ip_bytes.into()), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_mapped_ipv4_roundtrip() {
        let txn_id = [0x11; 12];
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&txn_id);

        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(0x01);
        let xor_port = 51820u16 ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        resp.extend_from_slice(&xor_port.to_be_bytes());
        let magic = STUN_MAGIC_COOKIE.to_be_bytes();
        let ip = [203u8, 0, 113, 77];
        for i in 0..4 {
            resp.push(ip[i] ^ magic[i]);
        }

        let parsed = parse_stun_binding_response(&resp, &txn_id).unwrap();
        assert_eq!(parsed, "203.0.113.77:51820".parse().unwrap());
    }

    #[tokio::test]
    async fn stun_udp_probe_ignores_noise_and_extracts_mapped_addr() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let expected_client = client.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(len, 20);
            let mut txn_id = [0u8; 12];
            txn_id.copy_from_slice(&buf[8..20]);

            let _ = server.send_to(b"noise-packet", from).await;

            let mut resp = Vec::new();
            resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
            resp.extend_from_slice(&12u16.to_be_bytes());
            resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            resp.extend_from_slice(&txn_id);
            resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.push(0);
            resp.push(0x01);
            let xor_port = from.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            resp.extend_from_slice(&xor_port.to_be_bytes());
            let IpAddr::V4(v4) = from.ip() else { unreachable!() };
            let magic = STUN_MAGIC_COOKIE.to_be_bytes();
            for (i, oct) in v4.octets().iter().enumerate() {
                resp.push(oct ^ magic[i]);
            }
            server.send_to(&resp, from).await.unwrap();
        });

        let mapped = probe_stun_server(&client, server_addr, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(mapped, expected_client);
        srv_task.await.unwrap();
    }
}
