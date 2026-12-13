# PeerBus Protocol

Open, zero-central-relay-required peer-to-peer virtual LAN and game lobby protocol powering **PeerBus** and embeddable inside **DeadStream**.

## Architecture
- **Host-as-Hub VPN:** The player creating a lobby runs the encrypted virtual LAN hub on their machine (zero central game-traffic servers required).
- **Virtual LAN + Broadcast Forwarding:** Assigns isolated RFC 6598 / private virtual subnets (`100.88.0.1` host, `100.88.0.2+` guests) and replicates IPv4 UDP broadcasts (`255.255.255.255`, subnet broadcasts, and `224.0.0.0/4` multicast) so LAN & Goldberg SteamEmu games discover rooms automatically.
- **Cryptographic Access Control:** Persistent `Ed25519` + `X25519` peer identities, `ChaCha20-Poly1305` packet AEAD, challenge-response lobby passwords, host lock, blocklist, and whitelist enforced directly by the host.

## Workspace Crates
- `crates/peerbus-proto`: Wire packet format, peer identity, AEAD session encryption, replay protection, lobby/filter models, host access control, and signaling messages.
