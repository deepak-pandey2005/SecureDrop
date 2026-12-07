#pragma once

#include "securedrop/proto.hpp"
#include "securedrop/server_storage.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>

namespace securedrop::server {

struct ServerConfig {
    std::uint16_t tcp_port = 9000;
    std::uint16_t udp_stun_port = 9001;
    std::filesystem::path db_path = "./securedrop_server.db";
};

/// Async signaling, UDP endpoint reflection (STUN-like), zero-knowledge relay,
/// and SQLite3-backed offline drop & history server.
class SecureDropServer {
public:
    explicit SecureDropServer(ServerConfig config);
    ~SecureDropServer();

    SecureDropServer(const SecureDropServer&) = delete;
    SecureDropServer& operator=(const SecureDropServer&) = delete;

    /// Start background I/O thread and bind TCP + UDP sockets.
    void start();

    /// Block until stopped (for standalone server binary).
    void run_blocking();

    /// Gracefully stop all sockets and background threads.
    void stop();

    std::uint16_t tcp_port() const noexcept;
    std::uint16_t udp_port() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace securedrop::server
