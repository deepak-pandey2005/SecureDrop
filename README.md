# SecureDrop

Cross-platform, zero-knowledge end-to-end encrypted file sharing built on a **Modern C++20** networking & cryptography core (`CMake`, `Asio`, `libsodium`, `libngtcp2`/QUIC, `SQLite3`) with a **Qt 6 (QtQuick / QML)** GUI for **Desktop & Android** (`app/`) and an interactive CLI (`securedrop-cli`).

---

## Architecture Overview

- **Transport**: QUIC (`libngtcp2` + `OpenSSL` over Asio UDP) with automatic TCP fallback (`Asio`), plus simultaneous UDP hole punching (`punch_udp_hole`).
- **Discovery**: UDP multicast LAN beacon (`239.255.77.88:53540`) and WAN UDP STUN-like endpoint reflection.
- **Cryptography (Zero-Knowledge E2EE)**: Ephemeral X25519 key exchange + PIN proof + keyed BLAKE2b session key derivation + `XChaCha20-Poly1305` per-chunk AEAD (with `transfer_id || chunk_index` as AAD) + full SHA-256 verification.
- **Resumable Transfers**: Partial downloads are persisted as `<file>.sdpart` + `<file>.sdpart.sha256` and resume from the last completed chunk on reconnect.
- **Server (`securedrop-server`)**: Async TCP signaling & zero-knowledge relay, UDP STUN reflector, and SQLite3 persistence (Argon2id accounts, session tokens, encrypted transfer history, TTL expiry, and atomic burn-after-download drops).

---

## Prerequisites

- **CMake** `>= 3.24` & **Ninja**
- **C++20 compiler** (`g++ >= 13` or `clang++ >= 16`)
- **System libraries**: `libsodium`, `openssl`, `sqlite3`, `libngtcp2`, `libngtcp2_crypto_ossl`, `pkg-config`, **Qt 6** (`Quick`, `QuickControls2`)

**Arch Linux:**
```bash
sudo pacman -S cmake ninja pkgconf gcc libsodium openssl sqlite ngtcp2 qt6-base qt6-declarative
```

**Ubuntu / Debian:**
```bash
sudo apt-get update
sudo apt-get install -y cmake ninja-build pkg-config g++ \
  libsodium-dev libsqlite3-dev libssl-dev libngtcp2-dev libngtcp2-crypto-ossl-dev \
  qt6-base-dev qt6-declarative-dev qml6-module-qtquick-controls qml6-module-qtquick-dialogs
```

---

## Step 1: Build Everything (Core + Server + CLI + Qt6 GUI) & Run Tests

```bash
cmake -B build -G Ninja -DENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

*(For a fast Release build without sanitizers: `cmake -B build -G Ninja -DENABLE_SANITIZERS=OFF -DCMAKE_BUILD_TYPE=Release && cmake --build build`.)*

---

## Step 2: Launch the Qt6 Desktop GUI (`securedrop-gui`)

```bash
./build/app/securedrop-gui
```

The GUI includes 5 tabs:
- **Nearby LAN**: Scan for peers via UDP multicast and click to auto-fill Direct P2P.
- **Direct P2P**: Send or receive files over QUIC (or toggle TCP fallback) with a 6-digit PIN and file picker.
- **WAN Relay**: Connect through `securedrop-server` using device labels (`alice` / `bob`).
- **Burn Drop**: Encrypt and upload offline drops or fetch & decrypt them.
- **History**: Refresh encrypted transfer history stored in SQLite3.

---

## Step 3: Build & Run on Android (Qt6)

1. Install **Qt for Android** (via Qt Online Installer) + **Android SDK / NDK**.
2. Open the root `CMakeLists.txt` in **Qt Creator** and select an **Android** kit (e.g. `Android Qt 6 arm64-v8a`), or configure via `qt-cmake`:
   ```bash
   <QT_ANDROID_DIR>/bin/qt-cmake -B build-android -G Ninja -DENABLE_SANITIZERS=OFF
   cmake --build build-android
   ```
3. Deploy the APK directly to a connected Android device or emulator from Qt Creator (or `androiddeployqt`).

---

## Step 4: CLI Usage (`securedrop-cli` & `securedrop-server`)

### Direct LAN P2P (2 Terminals)
```bash
# Terminal 1: Start receiver
./build/src/cli/securedrop-cli receive --out ./downloads

# Terminal 2: Discover or send
./build/src/cli/securedrop-cli discover --timeout 5
./build/src/cli/securedrop-cli send ./README.md --peer 127.0.0.1:<PORT> --pin <PIN>
```

### WAN Relay, STUN & Burn-After-Download Drops (3 Terminals)
```bash
# Terminal 1: Start server
./build/src/server/securedrop-server --port 9000 --stun-port 9001 --db ./securedrop_server.db

# Terminal 2: Receiver on WAN relay
./build/src/cli/securedrop-cli wan-receive --server 127.0.0.1:9000 --id bob --peer-id alice --pin 123456 --out ./downloads

# Terminal 3: Sender on WAN relay
./build/src/cli/securedrop-cli wan-send ./README.md --server 127.0.0.1:9000 --id alice --peer-id bob --pin 123456

# Offline burn-after-download drop
./build/src/cli/securedrop-cli drop-upload ./README.md --server 127.0.0.1:9000 --user alice --pass secret --id mydrop --pin 123456
./build/src/cli/securedrop-cli drop-fetch --server 127.0.0.1:9000 --id mydrop --pin 123456 --out ./fetched.md
```

---

## Project Layout

```text
SecureDrop/
├── CMakeLists.txt                   # Root C++20 CMake build (ASan/UBSan + Qt6 GUI)
├── include/securedrop/              # Public C++20 & C ABI headers
├── src/
│   ├── proto/                       # Binary wire protocol & framing
│   ├── core/                        # E2EE crypto, LAN discovery, QUIC/TCP, transfer, client, FFI, JNI
│   ├── server/                      # Signaling, STUN reflector, relay & SQLite3 storage
│   └── cli/                         # Interactive CLI (securedrop-cli)
├── tests/                           # doctest unit & integration tests
└── app/                             # Qt 6 (QtQuick / QML) GUI for Desktop & Android
```
