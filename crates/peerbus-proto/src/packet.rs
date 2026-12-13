use crate::{ProtoError, ProtoResult};
use std::net::Ipv4Addr;

pub const WIRE_MAGIC: [u8; 4] = *b"PB01";
pub const HEADER_LEN: usize = 16;
pub const VIRTUAL_MTU: usize = 1380;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    HandshakeInit = 1,
    HandshakeAck = 2,
    UnicastIp = 3,
    BroadcastIp = 4,
    Keepalive = 5,
    Ping = 6,
    Pong = 7,
    Kicked = 8,
    PeerDirectory = 9,
    HandshakeHello = 10,
    HandshakeChallenge = 11,
    HandshakeReject = 12,
}

impl TryFrom<u8> for FrameKind {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::HandshakeInit),
            2 => Ok(Self::HandshakeAck),
            3 => Ok(Self::UnicastIp),
            4 => Ok(Self::BroadcastIp),
            5 => Ok(Self::Keepalive),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            8 => Ok(Self::Kicked),
            9 => Ok(Self::PeerDirectory),
            10 => Ok(Self::HandshakeHello),
            11 => Ok(Self::HandshakeChallenge),
            12 => Ok(Self::HandshakeReject),
            _ => Err(ProtoError::MalformedPacket("unknown frame kind")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub kind: FrameKind,
    pub flags: u8,
    pub peer_slot: u16,
    pub seq: u64,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&WIRE_MAGIC);
        out[4] = self.kind as u8;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.peer_slot.to_be_bytes());
        out[8..16].copy_from_slice(&self.seq.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> ProtoResult<Self> {
        if buf.len() < HEADER_LEN {
            return Err(ProtoError::MalformedPacket("short header"));
        }
        if buf[0..4] != WIRE_MAGIC {
            return Err(ProtoError::InvalidMagic);
        }
        let kind = FrameKind::try_from(buf[4])?;
        let flags = buf[5];
        let peer_slot = u16::from_be_bytes([buf[6], buf[7]]);
        let seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
        Ok(Self {
            kind,
            flags,
            peer_slot,
            seq,
        })
    }
}

pub fn parse_ipv4_endpoints(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some((src, dst))
}

pub fn is_lan_broadcast_or_multicast(
    dst: Ipv4Addr,
    subnet_net: Ipv4Addr,
    subnet_mask: Ipv4Addr,
) -> bool {
    if dst.is_broadcast() || dst.is_multicast() {
        return true;
    }
    let mask_u32 = u32::from(subnet_mask);
    let net_u32 = u32::from(subnet_net) & mask_u32;
    let bcast_u32 = net_u32 | !mask_u32;
    u32::from(dst) == bcast_u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_roundtrip() {
        let hdr = FrameHeader {
            kind: FrameKind::BroadcastIp,
            flags: 3,
            peer_slot: 12,
            seq: 987654321,
        };
        let bytes = hdr.encode();
        assert_eq!(FrameHeader::decode(&bytes).unwrap(), hdr);
        assert!(matches!(FrameHeader::decode(&bytes[..4]), Err(ProtoError::MalformedPacket(_))));
    }

    #[test]
    fn broadcast_and_multicast_detection() {
        let net = Ipv4Addr::new(100, 88, 0, 0);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        assert!(is_lan_broadcast_or_multicast(Ipv4Addr::BROADCAST, net, mask));
        assert!(is_lan_broadcast_or_multicast(Ipv4Addr::new(100, 88, 0, 255), net, mask));
        assert!(is_lan_broadcast_or_multicast(Ipv4Addr::new(224, 0, 0, 251), net, mask));
        assert!(!is_lan_broadcast_or_multicast(Ipv4Addr::new(100, 88, 0, 2), net, mask));
    }
}
