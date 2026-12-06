#include "securedrop/transfer.hpp"
#include "securedrop/crypto.hpp"

#include <fstream>
#include <stdexcept>
#include <vector>

namespace securedrop::transfer {
namespace {

std::pair<proto::Sha256Digest, std::uint64_t> hash_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        throw std::runtime_error("failed to open file: " + path.string());
    }
    const auto size = static_cast<std::uint64_t>(in.tellg());
    in.seekg(0, std::ios::beg);

    crypto::Sha256Hasher hasher;
    std::vector<std::uint8_t> buf(proto::kDefaultChunkSize);
    while (in) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto n = static_cast<std::size_t>(in.gcount());
        if (n > 0) {
            hasher.update(std::span<const std::uint8_t>(buf.data(), n));
        }
    }
    return {hasher.finalize(), size};
}

} // namespace

void send_file(
    transport::PeerStream& stream,
    const proto::TransferId& device_id,
    const std::string& device_name,
    const std::string& pin,
    const std::filesystem::path& file_path,
    const ProgressCallback& on_progress) {
    // 1. Hello exchange
    stream.write_frame(proto::HelloMsg{
        .device_id = device_id,
        .device_name = device_name,
        .protocol_version = proto::kProtocolVersion,
    });
    const auto peer_hello_msg = stream.read_frame();
    const auto* peer_hello = std::get_if<proto::HelloMsg>(&peer_hello_msg);
    if (!peer_hello || peer_hello->protocol_version != proto::kProtocolVersion) {
        throw std::runtime_error("protocol version mismatch or unexpected Hello response");
    }

    // 2. X25519 + PIN proof key exchange
    const auto kp = crypto::generate_keypair();
    const auto my_proof = crypto::compute_pin_proof(kp.public_key, pin);
    stream.write_frame(proto::KeyExchangeMsg{
        .public_key = kp.public_key,
        .pin_proof = my_proof,
    });

    const auto peer_kex_msg = stream.read_frame();
    const auto* peer_kex = std::get_if<proto::KeyExchangeMsg>(&peer_kex_msg);
    if (!peer_kex) {
        throw std::runtime_error("expected KeyExchange message");
    }
    if (!crypto::verify_pin_proof(peer_kex->public_key, peer_kex->pin_proof, pin)) {
        throw std::runtime_error("PIN verification failed");
    }
    const auto session_key = crypto::derive_session_key(
        crypto::Role::Sender,
        kp,
        peer_kex->public_key,
        pin);

    // 3. Offer file
    const auto [sha256, file_size] = hash_file(file_path);
    const std::string file_name = file_path.filename().string();
    const auto transfer_id = crypto::random_id();

    stream.write_frame(proto::TransferOfferMsg{
        .transfer_id = transfer_id,
        .file = proto::FileMeta{
            .name = file_name,
            .size = file_size,
            .chunk_size = static_cast<std::uint32_t>(proto::kDefaultChunkSize),
            .sha256 = sha256,
        },
    });

    const auto accept_msg = stream.read_frame();
    if (const auto* rej = std::get_if<proto::TransferRejectMsg>(&accept_msg)) {
        throw std::runtime_error("transfer rejected: " + rej->reason);
    }
    const auto* acc = std::get_if<proto::TransferAcceptMsg>(&accept_msg);
    if (!acc || acc->transfer_id != transfer_id) {
        throw std::runtime_error("expected TransferAccept");
    }

    // 4. Stream encrypted chunks
    std::ifstream in(file_path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to reopen file for reading");
    }
    in.seekg(static_cast<std::streamoff>(acc->resume_chunk * proto::kDefaultChunkSize));

    std::uint64_t chunk_index = acc->resume_chunk;
    std::uint64_t bytes_sent = acc->resume_chunk * proto::kDefaultChunkSize;
    std::vector<std::uint8_t> buf(proto::kDefaultChunkSize);

    while (in) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto n = static_cast<std::size_t>(in.gcount());
        if (n == 0) {
            break;
        }
        auto [nonce, ciphertext] = crypto::encrypt_chunk(
            session_key,
            transfer_id,
            chunk_index,
            std::span<const std::uint8_t>(buf.data(), n));

        stream.write_frame(proto::EncryptedChunkMsg{
            .transfer_id = transfer_id,
            .chunk_index = chunk_index,
            .nonce = nonce,
            .ciphertext = std::move(ciphertext),
        });

        const auto ack_msg = stream.read_frame();
        const auto* ack = std::get_if<proto::ChunkAckMsg>(&ack_msg);
        if (!ack || ack->transfer_id != transfer_id || ack->chunk_index != chunk_index) {
            throw std::runtime_error("expected ChunkAck");
        }

        ++chunk_index;
        bytes_sent += n;
        if (on_progress) {
            on_progress(TransferProgress{
                .file_name = file_name,
                .bytes_transferred = bytes_sent,
                .total_bytes = file_size,
            });
        }
    }

    // 5. Finalize and wait for receiver's SHA-256 verification confirmation
    stream.write_frame(proto::TransferCompleteMsg{
        .transfer_id = transfer_id,
        .sha256 = sha256,
    });

    const auto confirm_msg = stream.read_frame();
    const auto* confirm = std::get_if<proto::TransferCompleteMsg>(&confirm_msg);
    if (!confirm || confirm->transfer_id != transfer_id || confirm->sha256 != sha256) {
        throw std::runtime_error("missing or mismatched final TransferComplete confirmation");
    }
}

std::filesystem::path receive_file(
    transport::PeerStream& stream,
    const proto::TransferId& device_id,
    const std::string& device_name,
    const std::string& pin,
    const std::filesystem::path& output_dir,
    const ProgressCallback& on_progress) {
    // 1. Hello exchange
    const auto peer_hello_msg = stream.read_frame();
    const auto* peer_hello = std::get_if<proto::HelloMsg>(&peer_hello_msg);
    if (!peer_hello || peer_hello->protocol_version != proto::kProtocolVersion) {
        throw std::runtime_error("protocol version mismatch or unexpected Hello");
    }
    stream.write_frame(proto::HelloMsg{
        .device_id = device_id,
        .device_name = device_name,
        .protocol_version = proto::kProtocolVersion,
    });

    // 2. X25519 + PIN proof key exchange
    const auto peer_kex_msg = stream.read_frame();
    const auto* peer_kex = std::get_if<proto::KeyExchangeMsg>(&peer_kex_msg);
    if (!peer_kex) {
        throw std::runtime_error("expected KeyExchange");
    }

    const auto kp = crypto::generate_keypair();
    const auto my_proof = crypto::compute_pin_proof(kp.public_key, pin);
    stream.write_frame(proto::KeyExchangeMsg{
        .public_key = kp.public_key,
        .pin_proof = my_proof,
    });

    if (!crypto::verify_pin_proof(peer_kex->public_key, peer_kex->pin_proof, pin)) {
        throw std::runtime_error("PIN verification failed");
    }
    const auto session_key = crypto::derive_session_key(
        crypto::Role::Receiver,
        kp,
        peer_kex->public_key,
        pin);

    // 3. Receive offer
    const auto offer_msg = stream.read_frame();
    const auto* offer = std::get_if<proto::TransferOfferMsg>(&offer_msg);
    if (!offer) {
        throw std::runtime_error("expected TransferOffer");
    }

    const auto safe_name = std::filesystem::path(offer->file.name).filename();
    std::filesystem::create_directories(output_dir);
    const auto dest_path = output_dir / (safe_name.empty() ? "received.bin" : safe_name);

    stream.write_frame(proto::TransferAcceptMsg{
        .transfer_id = offer->transfer_id,
        .resume_chunk = 0,
    });

    // 4. Receive and decrypt chunks
    std::ofstream out(dest_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("failed to create output file: " + dest_path.string());
    }

    crypto::Sha256Hasher hasher;
    std::uint64_t expected_chunk = 0;
    std::uint64_t bytes_received = 0;

    for (;;) {
        const auto msg = stream.read_frame();
        if (const auto* chunk = std::get_if<proto::EncryptedChunkMsg>(&msg)) {
            if (chunk->transfer_id != offer->transfer_id || chunk->chunk_index != expected_chunk) {
                throw std::runtime_error("unexpected chunk index or transfer_id");
            }
            std::vector<std::uint8_t> plaintext;
            try {
                plaintext = crypto::decrypt_chunk(
                    session_key,
                    offer->transfer_id,
                    chunk->chunk_index,
                    chunk->nonce,
                    chunk->ciphertext);
            } catch (const std::exception& e) {
                throw std::runtime_error(
                    std::string(e.what()) + " at chunk=" + std::to_string(chunk->chunk_index) +
                    " ct_len=" + std::to_string(chunk->ciphertext.size()));
            }

            out.write(
                reinterpret_cast<const char*>(plaintext.data()),
                static_cast<std::streamsize>(plaintext.size()));
            hasher.update(plaintext);
            bytes_received += plaintext.size();

            stream.write_frame(proto::ChunkAckMsg{
                .transfer_id = offer->transfer_id,
                .chunk_index = chunk->chunk_index,
            });

            ++expected_chunk;
            if (on_progress) {
                on_progress(TransferProgress{
                    .file_name = dest_path.filename().string(),
                    .bytes_transferred = bytes_received,
                    .total_bytes = offer->file.size,
                });
            }
        } else if (const auto* done = std::get_if<proto::TransferCompleteMsg>(&msg)) {
            if (done->transfer_id != offer->transfer_id) {
                throw std::runtime_error("mismatched transfer_id in TransferComplete");
            }
            out.flush();
            out.close();

            const auto actual_hash = hasher.finalize();
            if (actual_hash != done->sha256 || actual_hash != offer->file.sha256) {
                std::filesystem::remove(dest_path);
                throw std::runtime_error("SHA-256 verification failed; deleted corrupted file");
            }
            stream.write_frame(proto::TransferCompleteMsg{
                .transfer_id = offer->transfer_id,
                .sha256 = actual_hash,
            });
            return dest_path;
        } else {
            throw std::runtime_error("unexpected message during transfer");
        }
    }
}

} // namespace securedrop::transfer
