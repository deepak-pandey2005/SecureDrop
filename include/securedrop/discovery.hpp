#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace securedrop::discovery {

inline constexpr std::uint16_t kDiscoveryPort = 53540;
inline constexpr const char* kMulticastGroup = "239.255.77.88";

struct DiscoveredPeer {
    std::string device_id;
    std::string device_name;
    std::string address;
    std::uint16_t port = 0;
};

/// Lightweight UDP multicast LAN beacon & browser for discovering SecureDrop peers.
class LanDiscovery {
public:
    LanDiscovery();
    ~LanDiscovery();

    LanDiscovery(const LanDiscovery&) = delete;
    LanDiscovery& operator=(const LanDiscovery&) = delete;

    /// Start advertising this device on the LAN multicast group.
    void start_advertising(std::string device_id, std::string device_name, std::uint16_t service_port);

    /// Browse for peers for `timeout_ms` (or until `stop()` is called if `timeout_ms == 0`).
    std::vector<DiscoveredPeer> browse(
        std::uint32_t timeout_ms,
        const std::function<void(const DiscoveredPeer&)>& on_found = nullptr);

    void stop();

private:
    std::atomic<bool> running_{false};
    std::jthread adv_thread_;
};

} // namespace securedrop::discovery
