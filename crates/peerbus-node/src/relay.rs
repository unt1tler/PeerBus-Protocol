use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::Once,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::{connect_async, tungstenite::Message};

static RUSTLS_INIT: Once = Once::new();

pub const PUNCH_MARKER: &[u8; 4] = b"PBPR";
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum RelayControlMsg {
    Punch {
        #[serde(default, rename = "connId", skip_serializing_if = "Option::is_none")]
        conn_id: Option<u32>,
        #[serde(default, rename = "peerId", skip_serializing_if = "Option::is_none")]
        peer_id: Option<String>,
        #[serde(default)]
        endpoints: Vec<String>,
    },
    PunchAck {
        #[serde(default, rename = "connId", skip_serializing_if = "Option::is_none")]
        conn_id: Option<u32>,
        #[serde(default, rename = "hostEndpoints")]
        host_endpoints: Vec<String>,
    },
    GuestClosed {
        #[serde(rename = "connId")]
        conn_id: u32,
    },
    HostClosed,
    HostOffline,
}

#[derive(Debug)]
pub enum HostRelayEvent {
    Punch {
        conn_id: u32,
        endpoints: Vec<SocketAddr>,
    },
    Packet {
        conn_id: u32,
        bytes: Vec<u8>,
    },
    GuestClosed {
        conn_id: u32,
    },
}

#[derive(Debug)]
pub enum HostRelayOut {
    PunchAck {
        conn_id: u32,
        host_endpoints: Vec<SocketAddr>,
    },
    Packet {
        conn_id: u32,
        bytes: Vec<u8>,
    },
}

pub fn format_socket_addrs(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(ToString::to_string).collect()
}

pub fn parse_socket_addrs(raw: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        if let Ok(addr) = item.trim().parse::<SocketAddr>() {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

pub fn encode_host_relay_frame(conn_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&conn_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_host_relay_frame(frame: &[u8]) -> Option<(u32, &[u8])> {
    if frame.len() <= 4 {
        return None;
    }
    let conn_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    Some((conn_id, &frame[4..]))
}

pub async fn connect_relay_ws(
    url: &str,
) -> Option<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>
{
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    RUSTLS_INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
    match tokio::time::timeout(RELAY_CONNECT_TIMEOUT, connect_async(trimmed)).await {
        Ok(Ok((ws, _))) => Some(ws),
        _ => None,
    }
}

pub fn spawn_host_relay(
    ws_url: String,
    evt_tx: mpsc::Sender<HostRelayEvent>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> mpsc::Sender<HostRelayOut> {
    let (out_tx, mut out_rx) = mpsc::channel::<HostRelayOut>(512);
    tokio::spawn(async move {
        let mut ready_once = ready_tx;
        let mut backoff = Duration::from_millis(500);

        'outer: loop {
            let Some(ws) = connect_relay_ws(&ws_url).await else {
                drop(ready_once.take());
                if out_rx.is_closed() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    maybe = out_rx.recv() => {
                        if maybe.is_none() {
                            break 'outer;
                        }
                    }
                }
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            };

            backoff = Duration::from_millis(500);
            if let Some(tx) = ready_once.take() {
                let _ = tx.send(());
            }

            let (mut sink, mut stream) = ws.split();
            loop {
                tokio::select! {
                    msg = out_rx.recv() => {
                        let Some(out) = msg else {
                            let _ = sink.send(Message::Close(None)).await;
                            break 'outer;
                        };
                        let ws_msg = match out {
                            HostRelayOut::PunchAck { conn_id, host_endpoints } => {
                                let payload = RelayControlMsg::PunchAck {
                                    conn_id: Some(conn_id),
                                    host_endpoints: format_socket_addrs(&host_endpoints),
                                };
                                match serde_json::to_string(&payload) {
                                    Ok(s) => Message::Text(s.into()),
                                    Err(_) => continue,
                                }
                            }
                            HostRelayOut::Packet { conn_id, bytes } => {
                                Message::Binary(encode_host_relay_frame(conn_id, &bytes).into())
                            }
                        };
                        if sink.send(ws_msg).await.is_err() {
                            break;
                        }
                    }
                    inbound = stream.next() => {
                        let Some(Ok(frame)) = inbound else {
                            break;
                        };
                        match frame {
                            Message::Text(txt) => {
                                if let Ok(ctrl) = serde_json::from_str::<RelayControlMsg>(&txt) {
                                    match ctrl {
                                        RelayControlMsg::Punch { conn_id: Some(cid), endpoints, .. } => {
                                            let _ = evt_tx.send(HostRelayEvent::Punch {
                                                conn_id: cid,
                                                endpoints: parse_socket_addrs(&endpoints),
                                            }).await;
                                        }
                                        RelayControlMsg::GuestClosed { conn_id } => {
                                            let _ = evt_tx.send(HostRelayEvent::GuestClosed { conn_id }).await;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            Message::Binary(bin) => {
                                if let Some((conn_id, payload)) = decode_host_relay_frame(&bin) {
                                    let _ = evt_tx.send(HostRelayEvent::Packet {
                                        conn_id,
                                        bytes: payload.to_vec(),
                                    }).await;
                                }
                            }
                            Message::Ping(data) => {
                                if sink.send(Message::Pong(data)).await.is_err() {
                                    break;
                                }
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                }
            }
        }
    });
    out_tx
}
