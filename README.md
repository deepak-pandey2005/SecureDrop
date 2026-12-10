# SecureDrop

Cross-platform, zero-knowledge end-to-end encrypted file sharing built on a **Modern C++20** networking & cryptography core (`CMake`, `Asio`, `libsodium`, `libngtcp2`/QUIC, `SQLite3`) with a **JNI / C ABI** (`securedrop/ffi.h`, `src/core/jni.cpp`) and a **Kotlin Multiplatform / Jetpack Compose** UI (`app/` for Android + Desktop).

---

## Architecture Overview

- **Transport**: QUIC (`libngtcp2` + `OpenSSL` over Asio UDP) with automatic TCP fallback (`Asio`), plus simultaneous UDP hole punching (`punch_udp_hole`).
- **Discovery**: UDP multicast LAN beacon (`239.255.77.88:53540`) and WAN UDP STUN-like endpoint reflection.
- **Cryptography (Zero-Knowledge E2EE)**: Ephemeral X25519 key exchange + PIN proof + keyed BLAKE2b session key derivation + `XChaCha20-Poly1305` per-chunk AEAD (with `transfer_id || chunk_index` as AAD) + full SHA-256 verification.
- **Resumable Transfers**: Partial downloads are persisted as `<file>.sdpart` + `<file>.sdpart.sha256` and resume from the last completed chunk on reconnect.
- **Server (`securedrop-server`)**: Async TCP signaling & zero-knowledge relay, UDP STUN reflector, and SQLite3 persistence (Argon2id accounts, session tokens, encrypted transfer history, TTL expiry, and atomic burn-after-download drops).

---

## Prerequisites

### C++20 Core, Server & CLI
- **CMake** `>= 3.24` & **Ninja**
- **C++20 compiler** (`g++ >= 13` or `clang++ >= 16`)
- **System libraries**: `libsodium`, `openssl`, `sqlite3`, `libngtcp2`, `libngtcp2_crypto_ossl`, `pkg-config`

**Arch Linux:**
```bash
sudo pacman -S cmake ninja pkgconf gcc libsodium openssl sqlite ngtcp2 jdk-openjdk gradle
```

**Ubuntu / Debian:**
```bash
sudo apt-get update
sudo apt-get install -y cmake ninja-build pkg-config g++ \
  libsodium-dev libsqlite3-dev libssl-dev libngtcp2-dev libngtcp2-crypto-ossl-dev \
  openjdk-21-jdk gradle
```

---

## Step 1: Build & Test the C++20 Core, Server, and CLI

### Development Build (with AddressSanitizer + UndefinedBehaviorSanitizer)
```bash
cmake -B build -G Ninja -DENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

### Release / JNI Build (Required before running the Compose Desktop UI)
The JVM cannot load a shared library compiled with ASan unless `LD_PRELOAD` is set, so build with sanitizers disabled when running the Desktop UI:
```bash
cmake -B build -G Ninja -DENABLE_SANITIZERS=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

---

## Step 2: Direct LAN P2P Transfer (CLI)

Open **two terminals** on the same machine or local network:

```bash
# Terminal 1: Start receiver (prints bound port and 6-digit E2EE PIN)
./build/src/cli/securedrop-cli receive --out ./downloads
# Example output: Listening (QUIC) on 0.0.0.0:45123 | Pairing PIN: 482910
```

```bash
# Terminal 2: (Optional) Scan LAN peers via UDP multicast
./build/src/cli/securedrop-cli discover --timeout 5

# Terminal 2: Send a file over QUIC (or add --tcp for TCP fallback)
./build/src/cli/securedrop-cli send ./README.md --peer 127.0.0.1:45123 --pin 482910
```

---

## Step 3: WAN Relay, STUN Probe & Burn-After-Download Drops

Open **three terminals**:

### 1. Start the Server
```bash
# Terminal 1: Start signaling, STUN reflector, relay & SQLite3 server
./build/src/server/securedrop-server --port 9000 --stun-port 9001 --db ./securedrop_server.db
```

### 2. Probe Your Public Endpoint (STUN)
```bash
# Terminal 2: Discover observed public IP:port
./build/src/cli/securedrop-cli stun-probe --server 127.0.0.1:9001
```

### 3. Live E2EE WAN Relay Transfer
```bash
# Terminal 2: Receiver waits on relay
./build/src/cli/securedrop-cli wan-receive \
  --server 127.0.0.1:9000 --id bob --peer-id alice --pin 123456 --out ./downloads

# Terminal 3: Sender streams E2EE chunks through relay
./build/src/cli/securedrop-cli wan-send ./README.md \
  --server 127.0.0.1:9000 --id alice --peer-id bob --pin 123456
```

### 4. Offline Burn-After-Download Drop
```bash
# Upload (client-side XChaCha20-Poly1305 encrypted before upload)
./build/src/cli/securedrop-cli drop-upload ./README.md \
  --server 127.0.0.1:9000 --user alice --pass secret --id mydrop --pin 123456

# Fetch & decrypt (server atomically deletes the drop after first download)
./build/src/cli/securedrop-cli drop-fetch \
  --server 127.0.0.1:9000 --id mydrop --pin 123456 --out ./fetched.md
```

---

## Step 4: Run the Kotlin Multiplatform Compose Desktop App (`app/`)

1. Make sure `libsecuredrop_core.so` is built with JNI enabled and sanitizers **OFF**:
   ```bash
   cmake -B build -G Ninja -DENABLE_SANITIZERS=OFF -DCMAKE_BUILD_TYPE=Release
   cmake --build build
   ```
   Confirm CMake printed `-- Found JNI: ...`.
2. Launch the Compose Desktop UI:
   ```bash
   cd app
   gradle :run
   ```
3. Use the 5 tabs in the UI:
   - **Nearby LAN**: Scan for peers via UDP multicast and click **Select**.
   - **Direct P2P**: Send or receive files over QUIC (or toggle TCP fallback) with a 6-digit PIN.
   - **WAN Relay**: Connect through `securedrop-server` using device labels (`alice` / `bob`).
   - **Burn Drop**: Encrypt and upload offline drops or fetch & decrypt them.
   - **History**: Refresh encrypted transfer history stored in SQLite3.

---

## Step 5: Build & Run on Android (`app/`)

1. Cross-compile `securedrop_core` (`src/core` + `src/proto` + `libsodium` + `openssl` + `ngtcp2`) for Android ABIs (`arm64-v8a`, `x86_64`) using the Android NDK CMake toolchain and place the resulting `libsecuredrop_core.so` under `app/src/androidMain/jniLibs/<abi>/`.
2. Open `app/` in **Android Studio** (or run `gradle :assembleDebug` with `ANDROID_HOME` configured) and deploy to an emulator or physical device.

---

## Project Layout

```text
SecureDrop/
├── CMakeLists.txt                   # Root C++20 CMake build (ASan/UBSan + JNI)
├── include/securedrop/              # Public C++20 & C ABI headers
├── src/
│   ├── proto/                       # Binary wire protocol & framing
│   ├── core/                        # E2EE crypto, LAN discovery, QUIC/TCP, transfer, client, FFI, JNI
│   ├── server/                      # Signaling, STUN reflector, relay & SQLite3 storage
│   └── cli/                         # Interactive CLI (securedrop-cli)
├── tests/                           # doctest unit & integration tests
└── app/                             # Kotlin Multiplatform / Compose UI (Desktop + Android)
```
