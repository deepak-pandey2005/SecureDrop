#include "securedrop/discovery.hpp"

#include <asio.hpp>

#include <chrono>
#include <sstream>
#include <unordered_set>

namespace securedrop::discovery {
namespace {

std::string make_beacon_payload(
    const std::string& device_id,
    const std::string& device_name,
    std::uint16_t port) {
    return "SDDROP1|" + device_id + "|" + device_name + "|" + std::to_string(port);
}

bool parse_beacon_payload(
    const std::string& msg,
    const std::string& sender_ip,
    DiscoveredPeer& out) {
    if (!msg.starts_with("SDDROP1|")) {
        return false;
    }
    std::istringstream iss(msg);
    std::string magic, id, name, port_str;
    if (!std::getline(iss, magic, '|') ||
        !std::getline(iss, id, '|') ||
        !std::getline(iss, name, '|') ||
        !std::getline(iss, port_str, '|')) {
        return false;
    }
    try {
        out.device_id = std::move(id);
        out.device_name = std::move(name);
        out.address = sender_ip;
        out.port = static_cast<std::uint16_t>(std::stoul(port_str));
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

LanDiscovery::LanDiscovery() = default;

LanDiscovery::~LanDiscovery() {
    stop();
}

void LanDiscovery::start_advertising(
    std::string device_id,
    std::string device_name,
    std::uint16_t service_port) {
    stop();
    running_ = true;
    const std::string payload = make_beacon_payload(device_id, device_name, service_port);

    adv_thread_ = std::jthread([this, payload](std::stop_token st) {
        try {
            asio::io_context io;
            asio::ip::udp::socket sock(io, asio::ip::udp::v4());
            sock.set_option(asio::ip::multicast::hops(1));
            const asio::ip::udp::endpoint mcast_ep(
                asio::ip::make_address(kMulticastGroup),
                kDiscoveryPort);

            while (running_ && !st.stop_requested()) {
                asio::error_code ec;
                sock.send_to(asio::buffer(payload), mcast_ep, 0, ec);
                for (int i = 0; i < 10 && running_ && !st.stop_requested(); ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
            }
        } catch (...) {
        }
    });
}

std::vector<DiscoveredPeer> LanDiscovery::browse(
    std::uint32_t timeout_ms,
    const std::function<void(const DiscoveredPeer&)>& on_found) {
    std::vector<DiscoveredPeer> results;
    std::unordered_set<std::string> seen;

    asio::io_context io;
    asio::ip::udp::socket sock(io);
    const asio::ip::udp::endpoint listen_ep(asio::ip::udp::v4(), kDiscoveryPort);
    sock.open(listen_ep.protocol());
    sock.set_option(asio::ip::udp::socket::reuse_address(true));
    sock.bind(listen_ep);
    sock.set_option(asio::ip::multicast::join_group(asio::ip::make_address(kMulticastGroup)));

    std::array<char, 1024> buf{};
    asio::ip::udp::endpoint sender_ep;
    asio::steady_timer timer(io);

    std::function<void()> do_recv = [&]() {
        sock.async_receive_from(
            asio::buffer(buf),
            sender_ep,
            [&](const asio::error_code& ec, std::size_t n) {
                if (ec) {
                    return;
                }
                std::string msg(buf.data(), n);
                DiscoveredPeer peer;
                if (parse_beacon_payload(msg, sender_ep.address().to_string(), peer)) {
                    const std::string key = peer.device_id + "@" + peer.address + ":" + std::to_string(peer.port);
                    if (seen.insert(key).second) {
                        if (on_found) {
                            on_found(peer);
                        }
                        results.push_back(std::move(peer));
                    }
                }
                do_recv();
            });
    };

    do_recv();

    if (timeout_ms > 0) {
        timer.expires_after(std::chrono::milliseconds(timeout_ms));
        timer.async_wait([&](const asio::error_code&) {
            sock.close();
        });
    }

    io.run();
    return results;
}

void LanDiscovery::stop() {
    running_ = false;
    if (adv_thread_.joinable()) {
        adv_thread_.request_stop();
        adv_thread_.join();
    }
}

} // namespace securedrop::discovery
