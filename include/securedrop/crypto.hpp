#pragma once

#include "securedrop/proto.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace securedrop::crypto {

struct CryptoError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

using Key32 = std::array<std::uint8_t, 32>;

enum class Role {
    Sender,
    Receiver,
};

struct KeyPair {
    Key32 public_key{};
    Key32 secret_key{};

    ~KeyPair();
};

/// Initialize libsodium (thread-safe, idempotent).
void init_crypto();

/// Generate an ephemeral X25519 keypair.
KeyPair generate_keypair();

/// Compute a 32-byte commitment proof binding `public_key` to `pin` so wrong PINs fail early.
Key32 compute_pin_proof(const Key32& public_key, std::string_view pin);

/// Verify a peer's PIN commitment proof using constant-time comparison.
bool verify_pin_proof(const Key32& peer_public_key, const Key32& peer_proof, std::string_view pin);

/// Derive the shared 256-bit file encryption key from X25519 ECDH + PIN.
Key32 derive_session_key(
    Role role,
    const KeyPair& local_kp,
    const Key32& peer_public_key,
    std::string_view pin);

/// Encrypt a single chunk using XChaCha20-Poly1305 with AAD = transfer_id || chunk_index.
std::pair<proto::Nonce24, std::vector<std::uint8_t>> encrypt_chunk(
    const Key32& key,
    const proto::TransferId& transfer_id,
    std::uint64_t chunk_index,
    std::span<const std::uint8_t> plaintext);

/// Decrypt and authenticate a single chunk using XChaCha20-Poly1305.
std::vector<std::uint8_t> decrypt_chunk(
    const Key32& key,
    const proto::TransferId& transfer_id,
    std::uint64_t chunk_index,
    const proto::Nonce24& nonce,
    std::span<const std::uint8_t> ciphertext);

/// Incremental SHA-256 hasher.
class Sha256Hasher {
public:
    Sha256Hasher();
    ~Sha256Hasher();

    Sha256Hasher(const Sha256Hasher&) = delete;
    Sha256Hasher& operator=(const Sha256Hasher&) = delete;

    void update(std::span<const std::uint8_t> data);
    proto::Sha256Digest finalize();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/// Generate a random 16-byte UUIDv4-compatible identifier.
proto::TransferId random_id();

} // namespace securedrop::crypto
