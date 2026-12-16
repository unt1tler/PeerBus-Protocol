use crate::error::{NodeError, NodeResult};
use std::net::Ipv4Addr;
use tokio::sync::mpsc;

pub struct TunIO {
    pub rx_from_os: mpsc::Receiver<Vec<u8>>,
    pub tx_to_os: mpsc::Sender<Vec<u8>>,
}

pub struct AppNicHandle {
    pub tx_to_tun: mpsc::Sender<Vec<u8>>,
    pub rx_from_tun: mpsc::Receiver<Vec<u8>>,
}

impl AppNicHandle {
    pub async fn send_packet(&self, ip_packet: Vec<u8>) -> NodeResult<()> {
        self.tx_to_tun
            .send(ip_packet)
            .await
            .map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        self.rx_from_tun.recv().await
    }
}

pub fn loopback_nic(capacity: usize) -> (TunIO, AppNicHandle) {
    let (to_node_tx, to_node_rx) = mpsc::channel(capacity);
    let (to_os_tx, to_os_rx) = mpsc::channel(capacity);
    (
        TunIO {
            rx_from_os: to_node_rx,
            tx_to_os: to_os_tx,
        },
        AppNicHandle {
            tx_to_tun: to_node_tx,
            rx_from_tun: to_os_rx,
        },
    )
}

#[cfg(windows)]
pub mod windows {
    use crate::error::{NodeError, NodeResult};
    use std::net::Ipv4Addr;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use tokio::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub async fn configure_interface_ipv4(
        interface_name: &str,
        ip: Ipv4Addr,
        mask: Ipv4Addr,
    ) -> NodeResult<()> {
        let output = Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "interface",
                "ip",
                "set",
                "address",
                &format!("name={interface_name}"),
                "static",
                &ip.to_string(),
                &mask.to_string(),
            ])
            .output()
            .await?;
        if !output.status.success() {
            let msg = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(NodeError::Adapter(if msg.is_empty() {
                format!("netsh exited with {}", output.status)
            } else {
                msg
            }));
        }
        Ok(())
    }

    pub async fn allow_firewall_udp_port(rule_name: &str, exe_path: &Path, port: u16) -> NodeResult<()> {
        let program = exe_path.to_string_lossy();
        let port_str = port.to_string();
        let _ = Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .output()
            .await;

        let output = Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=in",
                "action=allow",
                "protocol=UDP",
                &format!("localport={port_str}"),
                &format!("program={program}"),
                "profile=any",
                "enable=yes",
            ])
            .output()
            .await?;
        if !output.status.success() {
            let msg = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(NodeError::Adapter(if msg.is_empty() {
                format!("firewall rule failed with {}", output.status)
            } else {
                msg
            }));
        }
        Ok(())
    }

    pub fn allow_firewall_udp_program(rule_name: &str, exe_path: &Path) -> NodeResult<()> {
        let program = exe_path.to_string_lossy();
        let _ = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .output();

        let output = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=in",
                "action=allow",
                "protocol=UDP",
                &format!("program={program}"),
                "profile=any",
                "enable=yes",
            ])
            .output()?;
        if !output.status.success() {
            let msg = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(NodeError::Adapter(if msg.is_empty() {
                format!("firewall rule failed with {}", output.status)
            } else {
                msg
            }));
        }
        Ok(())
    }

    pub fn allow_virtual_subnet_firewall(rule_name: &str, subnet_cidr: &str) -> NodeResult<()> {
        let _ = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .output();

        let output = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_name}"),
                "dir=in",
                "action=allow",
                "protocol=any",
                &format!("remoteip={subnet_cidr}"),
                "profile=any",
                "enable=yes",
            ])
            .output()?;
        if !output.status.success() {
            let msg = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(NodeError::Adapter(if msg.is_empty() {
                format!("subnet firewall rule failed with {}", output.status)
            } else {
                msg
            }));
        }
        Ok(())
    }
}

pub fn build_test_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 8 + payload.len()) as u16;
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
