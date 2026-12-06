#pragma once

#include "securedrop/proto.hpp"
#include "securedrop/transport.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>

namespace securedrop::transfer {

struct TransferProgress {
    std::string file_name;
    std::uint64_t bytes_transferred = 0;
    std::uint64_t total_bytes = 0;
};

using ProgressCallback = std::function<void(const TransferProgress&)>;

/// Send a file over `stream` using X25519 + PIN-authenticated E2EE.
void send_file(
    transport::PeerStream& stream,
    const proto::TransferId& device_id,
    const std::string& device_name,
    const std::string& pin,
    const std::filesystem::path& file_path,
    const ProgressCallback& on_progress = nullptr);

/// Receive and SHA-256 verify a file over `stream`, returning the saved path.
std::filesystem::path receive_file(
    transport::PeerStream& stream,
    const proto::TransferId& device_id,
    const std::string& device_name,
    const std::string& pin,
    const std::filesystem::path& output_dir,
    const ProgressCallback& on_progress = nullptr);

} // namespace securedrop::transfer
