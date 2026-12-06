# SecureDrop

Cross-platform, zero-knowledge end-to-end encrypted file sharing built on a shared Rust networking & cryptography core (`QUIC` / `TCP`, `mDNS`, `SPAKE2`, `XChaCha20-Poly1305`) and a Flutter desktop/mobile UI.

## Workspace Layout

- `crates/securedrop-proto` — Length-prefixed binary wire protocol and message framing
- `crates/securedrop-core` — E2EE crypto (`SPAKE2`, `HKDF-SHA256`, `XChaCha20-Poly1305`), mDNS LAN discovery, QUIC/TCP transport, and chunked transfer engine
- `crates/securedrop-cli` — Interactive CLI testbed for LAN discovery and P2P transfers
- `crates/securedrop-server` — *(Phase 2–3)* Signaling, NAT traversal, encrypted relay, SQLite auth & transfer history

## Quick Start (Phase 1 CLI)

```bash
# Run all unit and integration tests
cargo test --workspace

# Terminal 1: Start receiver
cargo run -p securedrop-cli -- receive

# Terminal 2: Discover peers on LAN
cargo run -p securedrop-cli -- discover

# Terminal 2: Send a file using the peer address and PIN shown in Terminal 1
cargo run -p securedrop-cli -- send ./path/to/file --peer 127.0.0.1:<PORT> --pin <PIN>
```
