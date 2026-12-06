# SecureDrop

Cross-platform, zero-knowledge end-to-end encrypted file sharing built on a **Modern C++20** networking & cryptography core (`CMake`, `Asio`, `libsodium`, `libngtcp2`/QUIC, `SQLite3`) with a C ABI (`securedrop/ffi.h`) for a **Flutter** desktop/mobile UI (`dart:ffi`).

## Project Layout

- `include/securedrop/` — Public C++20 headers (`proto.hpp`, `crypto.hpp`, `discovery.hpp`, `transport.hpp`, `transfer.hpp`, `ffi.h`)
- `src/proto/` — Length-prefixed binary wire protocol and message framing
- `src/core/` — E2EE crypto (`libsodium` X25519 + PIN-bound key derivation + XChaCha20-Poly1305), mDNS LAN discovery, QUIC/TCP transport, chunked transfer engine, and C FFI
- `src/cli/` — Interactive CLI testbed (`securedrop-cli`)
- `src/server/` — *(Phase 2–3)* Signaling, NAT traversal, encrypted relay, SQLite3 auth & transfer history
- `tests/` — Unit and end-to-end transfer tests (CTest + AddressSanitizer/UBSan)

## Build & Test (Phase 1)

```bash
cmake -B build -G Ninja -DENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Quick Start (Two Terminals)

```bash
# Terminal 1: Start receiver (prints port & 6-digit PIN)
./build/src/cli/securedrop-cli receive

# Terminal 2: Discover LAN peers or send a file
./build/src/cli/securedrop-cli discover
./build/src/cli/securedrop-cli send ./README.md --peer 127.0.0.1:<PORT> --pin <PIN>
```
