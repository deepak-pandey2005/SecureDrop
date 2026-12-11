#pragma once

#include "securedrop/proto.hpp"
#include "securedrop/transport.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace securedrop::client {

struct PublicEndpoint {
    std::string ip;
    std::uint16_t port = 0;
    std::uint16_t local_port = 0;
};

struct WanConnectionResult {
    std::unique_ptr<transport::PeerStream> stream;
    bool is_direct_p2p = false;
    std::string peer_endpoint;
};

/// Probe a SecureDrop STUN-like UDP reflector to learn our public IP:port.
PublicEndpoint probe_public_endpoint(
    const std::string& server_host,
    std::uint16_t stun_udp_port,
    std::uint16_t local_udp_port = 0);

/// Client for interacting with `securedrop-server` (accounts, signaling, relay, offline drops, history).
class ServerClient {
public:
    ServerClient(const std::string& host, std::uint16_t port);

    proto::AuthResultMsg register_account(const std::string& username, const std::string& password);
    proto::AuthResultMsg login(const std::string& username, const std::string& password);

    proto::EndpointResponseMsg register_peer(
        const std::string& session_token,
        const proto::TransferId& device_id,
        const std::string& device_name,
        std::uint16_t listen_port);

    proto::EndpointResponseMsg query_peer(const proto::TransferId& target_device_id);

    void send_relay(const proto::RelayForwardMsg& relay);
    proto::RelayForwardMsg receive_relay();

    /// Encrypt `file_path` client-side with `pin` (XChaCha20-Poly1305) and upload as an offline drop.
    bool upload_encrypted_drop(
        const std::string& session_token,
        const std::string& drop_id,
        const std::string& pin,
        const std::filesystem::path& file_path,
        std::uint32_t ttl_seconds = 3600,
        bool burn_after_download = true);

    /// Fetch an offline drop and decrypt it client-side with `pin` into `output_path`.
    bool fetch_encrypted_drop(
        const std::string& drop_id,
        const std::string& pin,
        const std::filesystem::path& output_path);

    void add_history(const std::string& session_token, const proto::HistoryEntry& entry);
    std::vector<proto::HistoryEntry> query_history(const std::string& session_token);

    /// Wrap this ServerClient in a `PeerStream` that tunnels E2EE frames via `RelayForwardMsg`.
    std::unique_ptr<transport::PeerStream> into_relay_stream(
        const proto::TransferId& local_device_id,
        const proto::TransferId& peer_device_id);

private:
    std::unique_ptr<transport::PeerStream> stream_;
};

/// Hybrid WAN listener:
/// 1. Probes STUN reflector on `stun_udp_port` (if > 0) to learn public UDP endpoint.
/// 2. Registers with `securedrop-server` and waits for sender signaling.
/// 3. Attempts UDP hole punching -> Direct QUIC; falls back to `RelayPeerStream` if blocked.
WanConnectionResult listen_wan_peer(
    const std::string& server_host,
    std::uint16_t server_tcp_port,
    std::uint16_t stun_udp_port,
    const proto::TransferId& my_id,
    const proto::TransferId& peer_id,
    const std::string& device_name,
    std::uint32_t punch_timeout_ms = 1200);

/// Hybrid WAN connector:
/// 1. Probes STUN reflector on `stun_udp_port` (if > 0) to learn public UDP endpoint.
/// 2. Queries `peer_id` on `securedrop-server` and signals our endpoint.
/// 3. Attempts UDP hole punching -> Direct QUIC; falls back to `RelayPeerStream` if blocked.
WanConnectionResult connect_wan_peer(
    const std::string& server_host,
    std::uint16_t server_tcp_port,
    std::uint16_t stun_udp_port,
    const proto::TransferId& my_id,
    const proto::TransferId& peer_id,
    const std::string& device_name,
    std::uint32_t punch_timeout_ms = 1200);

} // namespace securedrop::client
