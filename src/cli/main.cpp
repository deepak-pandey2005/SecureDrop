#include "securedrop/crypto.hpp"
#include "securedrop/discovery.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

namespace {

std::string get_device_name() {
    char buf[256]{};
    if (gethostname(buf, sizeof(buf) - 1) == 0) {
        return std::string(buf);
    }
    return "securedrop-device";
}

std::string format_id_hex(const securedrop::proto::TransferId& id) {
    std::ostringstream oss;
    for (std::size_t i = 0; i < 4; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(id[i]);
    }
    return oss.str();
}

std::string generate_pin() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(100000, 999999);
    return std::to_string(dist(gen));
}

void print_usage() {
    std::cout << "Usage:\n"
              << "  securedrop-cli discover [--timeout <sec>]\n"
              << "  securedrop-cli receive [--port <port>] [--out <dir>] [--pin <pin>] [--tcp]\n"
              << "  securedrop-cli send <file> --peer <host:port> --pin <pin> [--tcp]\n";
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    try {
        const std::string cmd = argv[1];
        const auto device_id = securedrop::crypto::random_id();
        const auto device_name = get_device_name();

        if (cmd == "discover") {
            std::uint32_t timeout_sec = 5;
            for (int i = 2; i < argc; ++i) {
                if (std::string(argv[i]) == "--timeout" && i + 1 < argc) {
                    timeout_sec = static_cast<std::uint32_t>(std::stoul(argv[++i]));
                }
            }
            securedrop::discovery::LanDiscovery disc;
            std::cout << "Scanning LAN for SecureDrop peers...\n";
            disc.browse(timeout_sec * 1000, [](const securedrop::discovery::DiscoveredPeer& p) {
                std::cout << "  + " << p.device_name << " (" << p.device_id << ") @ "
                          << p.address << ":" << p.port << "\n";
            });
            return 0;
        }

        if (cmd == "receive") {
            std::uint16_t port = 0;
            std::filesystem::path out_dir = "./downloads";
            std::string pin = generate_pin();
            bool use_tcp = false;

            for (int i = 2; i < argc; ++i) {
                const std::string arg = argv[i];
                if (arg == "--port" && i + 1 < argc) {
                    port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
                } else if (arg == "--out" && i + 1 < argc) {
                    out_dir = argv[++i];
                } else if (arg == "--pin" && i + 1 < argc) {
                    pin = argv[++i];
                } else if (arg == "--tcp") {
                    use_tcp = true;
                }
            }

            const auto kind = use_tcp ? securedrop::transport::TransportKind::Tcp
                                      : securedrop::transport::TransportKind::Quic;
            securedrop::discovery::LanDiscovery disc;
            const auto id_hex = format_id_hex(device_id);

            auto stream = securedrop::transport::listen_and_accept(
                port,
                kind,
                [&](std::uint16_t actual_port) {
                    disc.start_advertising(id_hex, device_name, actual_port);
                    std::cout << "Listening (" << (use_tcp ? "TCP" : "QUIC")
                              << ") on 0.0.0.0:" << actual_port << " | Pairing PIN: " << pin << "\n";
                });

            const auto saved = securedrop::transfer::receive_file(
                *stream,
                device_id,
                device_name,
                pin,
                out_dir,
                [](const securedrop::transfer::TransferProgress& p) {
                    std::cout << "\rReceiving " << p.file_name << ": "
                              << p.bytes_transferred << "/" << p.total_bytes << " bytes" << std::flush;
                });
            std::cout << "\nSaved verified file to " << saved << "\n";
            return 0;
        }

        if (cmd == "send") {
            if (argc < 3) {
                print_usage();
                return 1;
            }
            const std::filesystem::path file_path = argv[2];
            std::string peer;
            std::string pin;
            bool use_tcp = false;

            for (int i = 3; i < argc; ++i) {
                const std::string arg = argv[i];
                if (arg == "--peer" && i + 1 < argc) {
                    peer = argv[++i];
                } else if (arg == "--pin" && i + 1 < argc) {
                    pin = argv[++i];
                } else if (arg == "--tcp") {
                    use_tcp = true;
                }
            }

            const auto colon = peer.rfind(':');
            if (colon == std::string::npos || pin.empty()) {
                print_usage();
                return 1;
            }
            const std::string host = peer.substr(0, colon);
            const auto port = static_cast<std::uint16_t>(std::stoul(peer.substr(colon + 1)));
            const auto kind = use_tcp ? securedrop::transport::TransportKind::Tcp
                                      : securedrop::transport::TransportKind::Quic;

            auto stream = securedrop::transport::connect_peer(host, port, kind);
            securedrop::transfer::send_file(
                *stream,
                device_id,
                device_name,
                pin,
                file_path,
                [](const securedrop::transfer::TransferProgress& p) {
                    std::cout << "\rSending " << p.file_name << ": "
                              << p.bytes_transferred << "/" << p.total_bytes << " bytes" << std::flush;
                });
            std::cout << "\nTransfer complete and verified!\n";
            return 0;
        }

        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
