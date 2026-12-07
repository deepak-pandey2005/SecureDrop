#include "securedrop/client.hpp"
#include "securedrop/crypto.hpp"

#include <asio.hpp>
#include <sodium.h>

#include <array>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace securedrop::client {
namespace {

crypto::Key32 derive_drop_key(const std::string& drop_id, const std::string& pin) {
    crypto::init_crypto();
    crypto::Key32 key{};
    crypto_generichash_state st;
    crypto_generichash_init(
        &st,
        reinterpret_cast<const unsigned char*>(pin.data()),
        pin.size(),
        key.size());
    constexpr std::string_view domain = "securedrop-offline-drop-v1";
    crypto_generichash_update(
        &st,
        reinterpret_cast<const unsigned char*>(domain.data()),
        domain.size());
    crypto_generichash_update(
        &st,
        reinterpret_cast<const unsigned char*>(drop_id.data()),
        drop_id.size());
    crypto_generichash_final(&st, key.data(), key.size());
    return key;
}

} // namespace

PublicEndpoint probe_public_endpoint(
    const std::string& server_host,
    std::uint16_t stun_udp_port,
    std::uint16_t local_udp_port) {
    asio::io_context io;
    asio::ip::udp::resolver resolver(io);
    const auto ep = *resolver.resolve(asio::ip::udp::v4(), server_host, std::to_string(stun_udp_port)).begin();

    asio::ip::udp::socket sock(io, asio::ip::udp::endpoint(asio::ip::udp::v4(), local_udp_port));
    const std::string probe = "SDPROBE";
    sock.send_to(asio::buffer(probe), ep);

    std::array<char, 256> buf{};
    asio::ip::udp::endpoint sender;
    const std::size_t n = sock.receive_from(asio::buffer(buf), sender);
    const std::string reply(buf.data(), n);

    if (!reply.starts_with("SDSTUN1|")) {
        throw std::runtime_error("unexpected STUN reply: " + reply);
    }
    std::istringstream iss(reply);
    std::string magic, ip, port_str;
    std::getline(iss, magic, '|');
    std::getline(iss, ip, '|');
    std::getline(iss, port_str, '|');
    return PublicEndpoint{ip, static_cast<std::uint16_t>(std::stoul(port_str))};
}

ServerClient::ServerClient(const std::string& host, std::uint16_t port)
    : stream_(transport::connect_peer(host, port, transport::TransportKind::Tcp)) {}

proto::AuthResultMsg ServerClient::register_account(
    const std::string& username,
    const std::string& password) {
    stream_->write_frame(proto::RegisterAccountMsg{username, password});
    const auto resp = stream_->read_frame();
    if (const auto* auth = std::get_if<proto::AuthResultMsg>(&resp)) {
        return *auth;
    }
    throw std::runtime_error("unexpected response to RegisterAccount");
}

proto::AuthResultMsg ServerClient::login(
    const std::string& username,
    const std::string& password) {
    stream_->write_frame(proto::LoginAccountMsg{username, password});
    const auto resp = stream_->read_frame();
    if (const auto* auth = std::get_if<proto::AuthResultMsg>(&resp)) {
        return *auth;
    }
    throw std::runtime_error("unexpected response to LoginAccount");
}

proto::EndpointResponseMsg ServerClient::register_peer(
    const std::string& session_token,
    const proto::TransferId& device_id,
    const std::string& device_name,
    std::uint16_t listen_port) {
    stream_->write_frame(proto::PeerRegisterMsg{session_token, device_id, device_name, listen_port});
    const auto resp = stream_->read_frame();
    if (const auto* ep = std::get_if<proto::EndpointResponseMsg>(&resp)) {
        return *ep;
    }
    if (const auto* err = std::get_if<proto::ErrorMsg>(&resp)) {
        throw std::runtime_error(err->message);
    }
    throw std::runtime_error("unexpected response to PeerRegister");
}

proto::EndpointResponseMsg ServerClient::query_peer(const proto::TransferId& target_device_id) {
    stream_->write_frame(proto::EndpointQueryMsg{target_device_id});
    const auto resp = stream_->read_frame();
    if (const auto* ep = std::get_if<proto::EndpointResponseMsg>(&resp)) {
        return *ep;
    }
    throw std::runtime_error("unexpected response to EndpointQuery");
}

void ServerClient::send_relay(const proto::RelayForwardMsg& relay) {
    stream_->write_frame(relay);
}

proto::RelayForwardMsg ServerClient::receive_relay() {
    const auto resp = stream_->read_frame();
    if (const auto* relay = std::get_if<proto::RelayForwardMsg>(&resp)) {
        return *relay;
    }
    if (const auto* err = std::get_if<proto::ErrorMsg>(&resp)) {
        throw std::runtime_error(err->message);
    }
    throw std::runtime_error("expected RelayForwardMsg");
}

bool ServerClient::upload_encrypted_drop(
    const std::string& session_token,
    const std::string& drop_id,
    const std::string& pin,
    const std::filesystem::path& file_path,
    std::uint32_t ttl_seconds,
    bool burn_after_download) {
    std::ifstream in(file_path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to open file: " + file_path.string());
    }
    std::vector<std::uint8_t> plaintext(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>());

    const auto key = derive_drop_key(drop_id, pin);
    const proto::TransferId zero_tid{};
    const auto [nonce, ct] = crypto::encrypt_chunk(key, zero_tid, 0, plaintext);

    // Pack [24-byte nonce][ciphertext] as opaque_blob
    std::vector<std::uint8_t> blob;
    blob.reserve(24 + ct.size());
    blob.insert(blob.end(), nonce.begin(), nonce.end());
    blob.insert(blob.end(), ct.begin(), ct.end());

    stream_->write_frame(proto::OfflineDropUploadMsg{
        session_token,
        drop_id,
        ttl_seconds,
        burn_after_download,
        std::move(blob),
    });

    const auto resp = stream_->read_frame();
    if (const auto* res = std::get_if<proto::OfflineDropResultMsg>(&resp)) {
        return res->found;
    }
    if (const auto* err = std::get_if<proto::ErrorMsg>(&resp)) {
        throw std::runtime_error(err->message);
    }
    return false;
}

bool ServerClient::fetch_encrypted_drop(
    const std::string& drop_id,
    const std::string& pin,
    const std::filesystem::path& output_path) {
    stream_->write_frame(proto::OfflineDropFetchMsg{drop_id});
    const auto resp = stream_->read_frame();
    const auto* res = std::get_if<proto::OfflineDropResultMsg>(&resp);
    if (!res || !res->found || res->opaque_blob.size() < 24) {
        return false;
    }

    proto::Nonce24 nonce{};
    std::memcpy(nonce.data(), res->opaque_blob.data(), 24);
    const std::span<const std::uint8_t> ct(
        res->opaque_blob.data() + 24,
        res->opaque_blob.size() - 24);

    const auto key = derive_drop_key(drop_id, pin);
    const proto::TransferId zero_tid{};
    const auto plaintext = crypto::decrypt_chunk(key, zero_tid, 0, nonce, ct);

    if (output_path.has_parent_path()) {
        std::filesystem::create_directories(output_path.parent_path());
    }
    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    out.write(
        reinterpret_cast<const char*>(plaintext.data()),
        static_cast<std::streamsize>(plaintext.size()));
    return true;
}

void ServerClient::add_history(const std::string& session_token, const proto::HistoryEntry& entry) {
    stream_->write_frame(proto::HistoryAddMsg{session_token, entry});
    (void)stream_->read_frame();
}

std::vector<proto::HistoryEntry> ServerClient::query_history(const std::string& session_token) {
    stream_->write_frame(proto::HistoryQueryMsg{session_token});
    const auto resp = stream_->read_frame();
    if (const auto* hr = std::get_if<proto::HistoryResponseMsg>(&resp)) {
        return hr->entries;
    }
    return {};
}

} // namespace securedrop::client
