use crate::{
    error::{NodeError, NodeResult},
    tun::TunIO,
};
use peerbus_proto::{
    lobby::{DEFAULT_SUBNET_MASK, DEFAULT_SUBNET_PREFIX},
    packet::VIRTUAL_MTU,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread::JoinHandle as StdJoinHandle,
};
use tokio::{sync::mpsc, task::JoinHandle};
use wintun::{Adapter, Session, Wintun};

const PEERBUS_ADAPTER_GUID: u128 = 0x7065_6572_6275_735f_6e69_635f_3030_3031;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const RING_CAPACITY: u32 = 0x40_0000;

fn adapter_guid_for_name(name: &str) -> u128 {
    if name == "PeerBus" {
        return PEERBUS_ADAPTER_GUID;
    }
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for b in name.as_bytes() {
        h ^= u128::from(*b);
        h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    (h & !(0xF << 76) & !(0x3 << 62)) | (0x4 << 76) | (0x2 << 62)
}

fn format_subnet_cidr(ip: Ipv4Addr, mask: Ipv4Addr) -> String {
    let net = Ipv4Addr::from(u32::from(ip) & u32::from(mask));
    let prefix = u32::from(mask).count_ones();
    format!("{net}/{prefix}")
}

#[derive(Clone, Debug)]
pub struct WintunNicConfig {
    pub adapter_name: String,
    pub tunnel_type: String,
    pub dll_path: Option<PathBuf>,
    pub virtual_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub mtu: usize,
    pub metric: u32,
    pub allow_subnet_firewall: bool,
}

impl Default for WintunNicConfig {
    fn default() -> Self {
        Self {
            adapter_name: "PeerBus".into(),
            tunnel_type: "PeerBus".into(),
            dll_path: None,
            virtual_ip: Ipv4Addr::new(DEFAULT_SUBNET_PREFIX[0], DEFAULT_SUBNET_PREFIX[1], 0, 1),
            subnet_mask: DEFAULT_SUBNET_MASK,
            mtu: VIRTUAL_MTU,
            metric: 5,
            allow_subnet_firewall: true,
        }
    }
}

pub fn locate_wintun_dll(explicit: Option<&Path>) -> NodeResult<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(NodeError::Adapter(format!(
            "wintun.dll not found at {}",
            p.display()
        )));
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("wintun.dll"));
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local_app_data).join("PeerBus").join("wintun.dll"));
        candidates.push(PathBuf::from(local_app_data).join("DeadStream").join("wintun.dll"));
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }

    Err(NodeError::Adapter(
        "wintun.dll not found next to executable, working directory, or %LOCALAPPDATA%\\PeerBus"
            .into(),
    ))
}

pub struct WintunNic {
    adapter: Arc<Adapter>,
    session: Arc<Session>,
    adapter_index: u32,
    adapter_name: String,
    virtual_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    allow_subnet_firewall: bool,
    rx_thread: Option<StdJoinHandle<()>>,
    tx_task: Option<JoinHandle<()>>,
}

impl WintunNic {
    pub fn start(config: WintunNicConfig) -> NodeResult<(Self, TunIO)> {
        let dll_path = locate_wintun_dll(config.dll_path.as_deref())?;
        let wintun: Wintun = unsafe { wintun::load_from_path(&dll_path) }
            .map_err(|e| NodeError::Adapter(format!("failed to load {}: {e}", dll_path.display())))?;

        let guid = adapter_guid_for_name(&config.adapter_name);
        let adapter = match Adapter::open(&wintun, &config.adapter_name) {
            Ok(existing) => existing,
            Err(_) => Adapter::create(
                &wintun,
                &config.adapter_name,
                &config.tunnel_type,
                Some(guid),
            )
            .map_err(|e| {
                NodeError::Adapter(format!(
                    "failed to create Wintun adapter (Administrator rights required): {e}"
                ))
            })?,
        };

        let adapter_index = adapter
            .get_adapter_index()
            .map_err(|e| NodeError::Adapter(e.to_string()))?;

        adapter
            .set_network_addresses_tuple(
                IpAddr::V4(config.virtual_ip),
                IpAddr::V4(config.subnet_mask),
                None,
            )
            .map_err(|e| NodeError::Adapter(format!("failed to assign virtual IP: {e}")))?;

        let _ = set_interface_mtu(adapter_index, config.mtu);
        let _ = set_interface_metric(adapter_index, config.metric);

        if config.allow_subnet_firewall {
            let subnet_cidr = format_subnet_cidr(config.virtual_ip, config.subnet_mask);
            let rule_name = format!("PeerBus Virtual Subnet ({})", config.adapter_name);
            let _ = crate::tun::windows::allow_virtual_subnet_firewall(&rule_name, &subnet_cidr);
            if let Ok(exe) = std::env::current_exe() {
                let _ = crate::tun::windows::allow_firewall_udp_program(
                    "PeerBus P2P UDP",
                    &exe,
                );
            }
        }

        let session = Arc::new(
            adapter
                .start_session(RING_CAPACITY)
                .map_err(|e| NodeError::Adapter(format!("failed to start Wintun session: {e}")))?,
        );

        let (to_node_tx, to_node_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (to_os_tx, mut to_os_rx) = mpsc::channel::<Vec<u8>>(2048);

        let rx_session = Arc::clone(&session);
        let rx_thread = std::thread::Builder::new()
            .name("peerbus-wintun-rx".into())
            .spawn(move || loop {
                let pkt = match rx_session.receive_blocking() {
                    Ok(pkt) => pkt,
                    Err(_) => break,
                };
                let bytes = pkt.bytes();
                if bytes.len() < 20 || (bytes[0] >> 4) != 4 {
                    continue;
                }
                match to_node_tx.try_send(bytes.to_vec()) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            })
            .map_err(|e| NodeError::Adapter(format!("failed to spawn rx thread: {e}")))?;

        let tx_session = Arc::clone(&session);
        let tx_task = tokio::spawn(async move {
            while let Some(raw) = to_os_rx.recv().await {
                if raw.is_empty() || raw.len() > u16::MAX as usize {
                    continue;
                }
                if let Ok(mut pkt) = tx_session.allocate_send_packet(raw.len() as u16) {
                    pkt.bytes_mut().copy_from_slice(&raw);
                    tx_session.send_packet(pkt);
                }
            }
        });

        let tun = TunIO {
            rx_from_os: to_node_rx,
            tx_to_os: to_os_tx,
        };

        Ok((
            Self {
                adapter,
                session,
                adapter_index,
                adapter_name: config.adapter_name,
                virtual_ip: config.virtual_ip,
                subnet_mask: config.subnet_mask,
                allow_subnet_firewall: config.allow_subnet_firewall,
                rx_thread: Some(rx_thread),
                tx_task: Some(tx_task),
            },
            tun,
        ))
    }

    pub fn adapter(&self) -> &Arc<Adapter> {
        &self.adapter
    }

    pub fn adapter_index(&self) -> u32 {
        self.adapter_index
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn virtual_ip(&self) -> Ipv4Addr {
        self.virtual_ip
    }

    pub fn set_virtual_ip(&mut self, ip: Ipv4Addr, mask: Ipv4Addr) -> NodeResult<()> {
        self.adapter
            .set_network_addresses_tuple(IpAddr::V4(ip), IpAddr::V4(mask), None)
            .map_err(|e| NodeError::Adapter(format!("failed to update virtual IP: {e}")))?;
        self.virtual_ip = ip;
        self.subnet_mask = mask;
        if self.allow_subnet_firewall {
            let subnet_cidr = format_subnet_cidr(ip, mask);
            let rule_name = format!("PeerBus Virtual Subnet ({})", self.adapter_name);
            let _ = crate::tun::windows::allow_virtual_subnet_firewall(&rule_name, &subnet_cidr);
        }
        Ok(())
    }

    pub async fn shutdown(mut self) {
        let _ = self.session.shutdown();
        if let Some(task) = self.tx_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(handle) = self.rx_thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

impl Drop for WintunNic {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
        if let Some(task) = self.tx_task.take() {
            task.abort();
        }
        if let Some(handle) = self.rx_thread.take() {
            if tokio::runtime::Handle::try_current().is_err() {
                let _ = handle.join();
            }
        }
    }
}

fn set_interface_mtu(interface_index: u32, mtu: usize) -> NodeResult<()> {
    let out = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &interface_index.to_string(),
            &format!("mtu={mtu}"),
            "store=persistent",
        ])
        .output()?;
    if !out.status.success() {
        return Err(NodeError::Adapter(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    Ok(())
}

fn set_interface_metric(interface_index: u32, metric: u32) -> NodeResult<()> {
    let out = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "interface",
            &interface_index.to_string(),
            &format!("metric={metric}"),
        ])
        .output()?;
    if !out.status.success() {
        return Err(NodeError::Adapter(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_wintun_explicit_missing_returns_adapter_error() {
        let missing = Path::new("Z:\\nonexistent\\peerbus_missing\\wintun.dll");
        let err = locate_wintun_dll(Some(missing)).unwrap_err();
        assert!(matches!(err, NodeError::Adapter(_)));
    }
}
