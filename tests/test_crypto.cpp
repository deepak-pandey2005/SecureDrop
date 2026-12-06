#include <doctest/doctest.h>

#include "securedrop/crypto.hpp"

using namespace securedrop::crypto;

TEST_CASE("matching PIN derives identical session key") {
    const auto sender_kp = generate_keypair();
    const auto receiver_kp = generate_keypair();

    const auto s_proof = compute_pin_proof(sender_kp.public_key, "482910");
    const auto r_proof = compute_pin_proof(receiver_kp.public_key, "482910");

    CHECK(verify_pin_proof(sender_kp.public_key, s_proof, "482910"));
    CHECK(verify_pin_proof(receiver_kp.public_key, r_proof, "482910"));
    CHECK_FALSE(verify_pin_proof(sender_kp.public_key, s_proof, "000000"));

    const auto s_key = derive_session_key(Role::Sender, sender_kp, receiver_kp.public_key, "482910");
    const auto r_key = derive_session_key(Role::Receiver, receiver_kp, sender_kp.public_key, "482910");
    CHECK(s_key == r_key);
}

TEST_CASE("chunk encryption roundtrip and AAD tamper detection") {
    const Key32 key{0x42};
    const auto tid = random_id();
    const std::vector<std::uint8_t> data{'h', 'e', 'l', 'l', 'o', ' ', 'c', '+', '+'};

    const auto [nonce, ct] = encrypt_chunk(key, tid, 0, data);
    const auto pt = decrypt_chunk(key, tid, 0, nonce, ct);
    CHECK(pt == data);

    // Wrong chunk index must fail AEAD authentication
    CHECK_THROWS_AS(decrypt_chunk(key, tid, 1, nonce, ct), CryptoError);
}
