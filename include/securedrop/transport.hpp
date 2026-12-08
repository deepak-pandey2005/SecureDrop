#pragma once

#include "securedrop/proto.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>

namespace securedrop::transport {

struct TransportError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// Abstract framed message stream (implemented by both QUIC and TCP transports).
class PeerStream {
public:
    virtual ~PeerStream() = default;

    virtual void write_frame(const proto::Message& msg) = 0;
    virtual proto::Message read_frame() = 0;
    virtual void close() = 0;
};

enum class TransportKind {
    Quic,
    Tcp,
};

/// Connect to a remote peer over QUIC (`libngtcp2` + `OpenSSL`) or TCP fallback.
std::unique_ptr<PeerStream> connect_peer(
    const std::string& host,
    std::uint16_t port,
    TransportKind kind = TransportKind::Quic);

/// Listen on `port` (0 = OS-assigned ephemeral port), invoke `on_bound(actual_port)`,
/// and accept a single incoming peer stream.
std::unique_ptr<PeerStream> listen_and_accept(
    std::uint16_t port,
    TransportKind kind = TransportKind::Quic,
    const std::function<void(std::uint16_t)>& on_bound = nullptr);

/// Attempt simultaneous UDP hole punching from `local_udp_port` to `peer_host:peer_port`.
/// Returns true if bidirectional UDP reachability is established within `timeout_ms`.
bool punch_udp_hole(
    std::uint16_t local_udp_port,
    const std::string& peer_host,
    std::uint16_t peer_port,
    std::uint32_t timeout_ms = 1500);

} // namespace securedrop::transport
