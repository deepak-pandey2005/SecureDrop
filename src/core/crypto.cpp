#include "securedrop/crypto.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>

namespace securedrop::crypto {
namespace {

std::array<std::uint8_t, 24> build_aad(
    const proto::TransferId& transfer_id,
    std::uint64_t chunk_index) {
    std::array<std::uint8_t, 24> aad{};
    std::memcpy(aad.data(), transfer_id.data(), 16);
    for (int i = 0; i < 8; ++i) {
        aad[16 + i] = static_cast<std::uint8_t>((chunk_index >> (56 - i * 8)) & 0xFF);
    }
    return aad;
}

} // namespace

void init_crypto() {
    if (sodium_init() < 0) {
        throw CryptoError("failed to initialize libsodium");
    }
}

KeyPair::~KeyPair() {
    sodium_memzero(secret_key.data(), secret_key.size());
}

KeyPair generate_keypair() {
    init_crypto();
    KeyPair kp;
    if (crypto_kx_keypair(kp.public_key.data(), kp.secret_key.data()) != 0) {
        throw CryptoError("crypto_kx_keypair failed");
    }
    return kp;
}

Key32 compute_pin_proof(const Key32& public_key, std::string_view pin) {
    init_crypto();
    Key32 proof{};
    crypto_generichash_state state;
    crypto_generichash_init(
        &state,
        reinterpret_cast<const unsigned char*>(pin.data()),
        pin.size(),
        proof.size());
    constexpr std::string_view domain = "securedrop-pin-proof-v1";
    crypto_generichash_update(
        &state,
        reinterpret_cast<const unsigned char*>(domain.data()),
        domain.size());
    crypto_generichash_update(&state, public_key.data(), public_key.size());
    crypto_generichash_final(&state, proof.data(), proof.size());
    return proof;
}

bool verify_pin_proof(
    const Key32& peer_public_key,
    const Key32& peer_proof,
    std::string_view pin) {
    const auto expected = compute_pin_proof(peer_public_key, pin);
    return sodium_memcmp(expected.data(), peer_proof.data(), expected.size()) == 0;
}

Key32 derive_session_key(
    Role role,
    const KeyPair& local_kp,
    const Key32& peer_public_key,
    std::string_view pin) {
    init_crypto();

    Key32 shared_ecdh{};
    if (crypto_scalarmult(shared_ecdh.data(), local_kp.secret_key.data(), peer_public_key.data()) != 0) {
        throw CryptoError("X25519 scalar multiplication failed");
    }

    // Order public keys deterministically so both Sender and Receiver hash the exact same transcript.
    const auto& sender_pk = (role == Role::Sender) ? local_kp.public_key : peer_public_key;
    const auto& receiver_pk = (role == Role::Receiver) ? local_kp.public_key : peer_public_key;

    Key32 session_key{};
    crypto_generichash_state state;
    crypto_generichash_init(&state, shared_ecdh.data(), shared_ecdh.size(), session_key.size());
    constexpr std::string_view domain = "securedrop-session-v1";
    crypto_generichash_update(
        &state,
        reinterpret_cast<const unsigned char*>(domain.data()),
        domain.size());
    crypto_generichash_update(&state, sender_pk.data(), sender_pk.size());
    crypto_generichash_update(&state, receiver_pk.data(), receiver_pk.size());
    crypto_generichash_update(
        &state,
        reinterpret_cast<const unsigned char*>(pin.data()),
        pin.size());
    crypto_generichash_final(&state, session_key.data(), session_key.size());

    sodium_memzero(shared_ecdh.data(), shared_ecdh.size());
    return session_key;
}

std::pair<proto::Nonce24, std::vector<std::uint8_t>> encrypt_chunk(
    const Key32& key,
    const proto::TransferId& transfer_id,
    std::uint64_t chunk_index,
    std::span<const std::uint8_t> plaintext) {
    init_crypto();

    proto::Nonce24 nonce{};
    randombytes_buf(nonce.data(), nonce.size());

    const auto aad = build_aad(transfer_id, chunk_index);
    std::vector<std::uint8_t> ciphertext(
        plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ct_len = 0;

    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            ciphertext.data(),
            &ct_len,
            plaintext.data(),
            plaintext.size(),
            aad.data(),
            aad.size(),
            nullptr,
            nonce.data(),
            key.data()) != 0) {
        throw CryptoError("chunk encryption failed");
    }

    ciphertext.resize(static_cast<std::size_t>(ct_len));
    return {nonce, std::move(ciphertext)};
}

std::vector<std::uint8_t> decrypt_chunk(
    const Key32& key,
    const proto::TransferId& transfer_id,
    std::uint64_t chunk_index,
    const proto::Nonce24& nonce,
    std::span<const std::uint8_t> ciphertext) {
    init_crypto();

    if (ciphertext.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw CryptoError("ciphertext shorter than AEAD tag");
    }

    const auto aad = build_aad(transfer_id, chunk_index);
    std::vector<std::uint8_t> plaintext(
        ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long pt_len = 0;

    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plaintext.data(),
            &pt_len,
            nullptr,
            ciphertext.data(),
            ciphertext.size(),
            aad.data(),
            aad.size(),
            nonce.data(),
            key.data()) != 0) {
        throw CryptoError("chunk decryption failed (tampered data or wrong key)");
    }

    plaintext.resize(static_cast<std::size_t>(pt_len));
    return plaintext;
}

struct Sha256Hasher::Impl {
    crypto_hash_sha256_state state{};
};

Sha256Hasher::Sha256Hasher() : impl_(std::make_unique<Impl>()) {
    init_crypto();
    crypto_hash_sha256_init(&impl_->state);
}

Sha256Hasher::~Sha256Hasher() = default;

void Sha256Hasher::update(std::span<const std::uint8_t> data) {
    crypto_hash_sha256_update(&impl_->state, data.data(), data.size());
}

proto::Sha256Digest Sha256Hasher::finalize() {
    proto::Sha256Digest digest{};
    crypto_hash_sha256_final(&impl_->state, digest.data());
    return digest;
}

proto::TransferId random_id() {
    init_crypto();
    proto::TransferId id{};
    randombytes_buf(id.data(), id.size());
    // Set UUID v4 version & variant bits
    id[6] = (id[6] & 0x0F) | 0x40;
    id[8] = (id[8] & 0x3F) | 0x80;
    return id;
}

} // namespace securedrop::crypto
