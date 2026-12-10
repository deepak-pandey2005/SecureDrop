# SecureDrop

Cross-platform, zero-knowledge end-to-end encrypted file sharing built on a **Modern C++20** networking & cryptography core (`CMake`, `Asio`, `libsodium`, `libngtcp2`/QUIC, `SQLite3`) with a **JNI / C ABI** (`securedrop/ffi.h`, `src/core/jni.cpp`) and a **Kotlin Multiplatform / Jetpack Compose** UI (`app/` for Android + Desktop).

## Project Layout

- `include/securedrop/` — Public C++20 headers (`proto.hpp`, `crypto.hpp`, `discovery.hpp`, `transport.hpp`, `transfer.hpp`, `client.hpp`, `server.hpp`, `server_storage.hpp`, `ffi.h`)
- `src/proto/` — Length-prefixed binary wire protocol and message framing
- `src/core/` — E2EE crypto (`libsodium` X25519 + PIN-bound key derivation + XChaCha20-Poly1305), UDP multicast LAN discovery, QUIC/TCP transport, chunked resumable transfer engine (`.sdpart`), `ServerClient`, C FFI, and JNI bridge
- `src/server/` — Async signaling, UDP STUN-like endpoint reflector, zero-knowledge relay, and SQLite3-backed accounts, history, and burn-after-download TTL drops
- `src/cli/` — Interactive CLI testbed (`securedrop-cli`)
- `app/` — Kotlin Multiplatform / Compose UI (`androidMain` + `desktopMain` calling `libsecuredrop_core` via JNI)
- `tests/` — Unit and integration tests (CTest + AddressSanitizer/UBSan)

## Build & Test (C++20 Core + Server + CLI + JNI)

```bash
cmake -B build -G Ninja -DENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Quick Start (CLI)

```bash
# Direct LAN P2P (QUIC)
./build/src/cli/securedrop-cli receive
./build/src/cli/securedrop-cli discover
./build/src/cli/securedrop-cli send ./README.md --peer 127.0.0.1:<PORT> --pin <PIN>

# Signaling, STUN, WAN Relay & E2EE Burn-After-Download Drop
./build/src/server/securedrop-server --port 9000 --stun-port 9001
./build/src/cli/securedrop-cli stun-probe --server 127.0.0.1:9001
./build/src/cli/securedrop-cli drop-upload ./README.md --server 127.0.0.1:9000 --user alice --pass secret --id mydrop --pin 123456
./build/src/cli/securedrop-cli drop-fetch --server 127.0.0.1:9000 --id mydrop --pin 123456 --out ./fetched.md
```

## Kotlin Multiplatform / Compose UI (`app/`)

1. Build `libsecuredrop_core.so` (with JNI enabled and sanitizers off for JVM loading):
   ```bash
   cmake -B build -G Ninja -DENABLE_SANITIZERS=OFF
   cmake --build build
   ```
2. Run the Compose Desktop app from `app/`:
   ```bash
   cd app
   gradle :run
   ```
3. Or open `app/` in Android Studio / IntelliJ IDEA to build and run the Android target (`androidMain`).
