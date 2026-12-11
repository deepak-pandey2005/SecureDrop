#include "securedrop/client.hpp"
#include "securedrop/crypto.hpp"
#include "securedrop/discovery.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <unistd.h>

#include <algorithm>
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

securedrop::proto::TransferId id_from_label(const std::string& label) {
    securedrop::crypto::Sha256Hasher h;
    h.update(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(label.data()),
        label.size()));
    const auto digest = h.finalize();
    securedrop::proto::TransferId id{};
    std::copy_n(digest.begin(), id.size(), id.begin());
    return id;
}

void print_usage() {
    std::cout << "Usage:\n"
              << "  securedrop-cli discover [--timeout <sec>]\n"
              << "  securedrop-cli receive [--port <port>] [--out <dir>] [--pin <pin>] [--tcp]\n"
              << "  securedrop-cli send <file> --peer <host:port> --pin <pin> [--tcp]\n"
              << "  securedrop-cli stun-probe --server <host:udp_port>\n"
              << "  securedrop-cli drop-upload <file> --server <host:port> --user <u> --pass <p> --id <drop_id> --pin <pin>\n"
              << "  securedrop-cli drop-fetch --server <host:port> --id <drop_id> --pin <pin> --out <file>\n"
              << "  securedrop-cli wan-receive --server <host:port> [--stun-port <9001>] --id <my_id> --peer-id <peer_id> --pin <pin> [--out <dir>]\n"
              << "  securedrop-cli wan-send <file> --server <host:port> [--stun-port <9001>] --id <my_id> --peer-id <peer_id> --pin <pin>\n";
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

        if (cmd == "stun-probe") {
            std::string server;
            for (int i = 2; i < argc; ++i) {
                if (std::string(argv[i]) == "--server" && i + 1 < argc) {
                    server = argv[++i];
                }
            }
            const auto colon = server.rfind(':');
            if (colon == std::string::npos) {
                print_usage();
                return 1;
            }
            const auto pub = securedrop::client::probe_public_endpoint(
                server.substr(0, colon),
                static_cast<std::uint16_t>(std::stoul(server.substr(colon + 1))));
            std::cout << "Observed public endpoint: " << pub.ip << ":" << pub.port << "\n";
            return 0;
        }

        if (cmd == "drop-upload") {
            if (argc < 3) {
                print_usage();
                return 1;
            }
            const std::filesystem::path file_path = argv[2];
            std::string server, user, pass, drop_id, pin;
            for (int i = 3; i < argc; ++i) {
                const std::string arg = argv[i];
                if (arg == "--server" && i + 1 < argc) server = argv[++i];
                else if (arg == "--user" && i + 1 < argc) user = argv[++i];
                else if (arg == "--pass" && i + 1 < argc) pass = argv[++i];
                else if (arg == "--id" && i + 1 < argc) drop_id = argv[++i];
                else if (arg == "--pin" && i + 1 < argc) pin = argv[++i];
            }
            const auto colon = server.rfind(':');
            if (colon == std::string::npos || user.empty() || pass.empty() || drop_id.empty() || pin.empty()) {
                print_usage();
                return 1;
            }
            securedrop::client::ServerClient cli(
                server.substr(0, colon),
                static_cast<std::uint16_t>(std::stoul(server.substr(colon + 1))));
            auto auth = cli.login(user, pass);
            if (!auth.ok) {
                auth = cli.register_account(user, pass);
            }
            if (!auth.ok) {
                std::cerr << "Auth failed: " << auth.message << "\n";
                return 1;
            }
            if (cli.upload_encrypted_drop(auth.session_token, drop_id, pin, file_path)) {
                std::cout << "Uploaded E2EE burn-after-download drop: " << drop_id << "\n";
                return 0;
            }
            return 1;
        }

        if (cmd == "drop-fetch") {
            std::string server, drop_id, pin;
            std::filesystem::path out_file;
            for (int i = 2; i < argc; ++i) {
                const std::string arg = argv[i];
                if (arg == "--server" && i + 1 < argc) server = argv[++i];
                else if (arg == "--id" && i + 1 < argc) drop_id = argv[++i];
                else if (arg == "--pin" && i + 1 < argc) pin = argv[++i];
                else if (arg == "--out" && i + 1 < argc) out_file = argv[++i];
            }
            const auto colon = server.rfind(':');
            if (colon == std::string::npos || drop_id.empty() || pin.empty() || out_file.empty()) {
                print_usage();
                return 1;
            }
            securedrop::client::ServerClient cli(
                server.substr(0, colon),
                static_cast<std::uint16_t>(std::stoul(server.substr(colon + 1))));
            if (cli.fetch_encrypted_drop(drop_id, pin, out_file)) {
                std::cout << "Decrypted and saved drop to " << out_file << "\n";
                return 0;
            }
            std::cerr << "Drop not found or expired.\n";
            return 1;
        }

        if (cmd == "wan-receive") {
            std::string server, my_label, peer_label;
            std::string pin = generate_pin();
            std::filesystem::path out_dir = "./downloads";
            std::uint16_t stun_port = 9001;
            for (int i = 2; i < argc; ++i) {
                const std::string arg = argv[i];
                if (arg == "--server" && i + 1 < argc) server = argv[++i];
                else if (arg == "--stun-port" && i + 1 < argc) stun_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
                else if (arg == "--id" && i + 1 < argc) my_label = argv[++i];
                else if (arg == "--peer-id" && i + 1 < argc) peer_label = argv[++i];
                else if (arg == "--pin" && i + 1 < argc) pin = argv[++i];
                else if (arg == "--out" && i + 1 < argc) out_dir = argv[++i];
            }
            const auto colon = server.rfind(':');
            if (colon == std::string::npos || my_label.empty() || peer_label.empty()) {
                print_usage();
                return 1;
            }
            const auto my_id = id_from_label(my_label);
            const auto peer_id = id_from_label(peer_label);
            std::cout << "Waiting for '" << peer_label << "' (STUN+HolePunch, fallback=Relay) | PIN: " << pin << "\n";

            auto wan = securedrop::client::listen_wan_peer(
                server.substr(0, colon),
                static_cast<std::uint16_t>(std::stoul(server.substr(colon + 1))),
                stun_port,
                my_id,
                peer_id,
                device_name);
            std::cout << "Connected via "
                      << (wan.is_direct_p2p ? "Direct QUIC P2P" : "E2EE Relay Fallback")
                      << " (" << wan.peer_endpoint << ")\n";

            const auto saved = securedrop::transfer::receive_file(
                *wan.stream,
                my_id,
                device_name,
                pin,
                out_dir,
                [](const securedrop::transfer::TransferProgress& p) {
                    std::cout << "\rReceiving (WAN) " << p.file_name << ": "
                              << p.bytes_transferred << "/" << p.total_bytes << " bytes" << std::flush;
                });
            std::cout << "\nSaved verified file to " << saved << "\n";
            return 0;
        }

        if (cmd == "wan-send") {
            if (argc < 3) {
                print_usage();
                return 1;
            }
            const std::filesystem::path file_path = argv[2];
            std::string server, my_label, peer_label, pin;
            std::uint16_t stun_port = 9001;
            for (int i = 3; i < argc; ++i) {
                const std::string arg = argv[i];
                if (arg == "--server" && i + 1 < argc) server = argv[++i];
                else if (arg == "--stun-port" && i + 1 < argc) stun_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
                else if (arg == "--id" && i + 1 < argc) my_label = argv[++i];
                else if (arg == "--peer-id" && i + 1 < argc) peer_label = argv[++i];
                else if (arg == "--pin" && i + 1 < argc) pin = argv[++i];
            }
            const auto colon = server.rfind(':');
            if (colon == std::string::npos || my_label.empty() || peer_label.empty() || pin.empty()) {
                print_usage();
                return 1;
            }
            const auto my_id = id_from_label(my_label);
            const auto peer_id = id_from_label(peer_label);
            auto wan = securedrop::client::connect_wan_peer(
                server.substr(0, colon),
                static_cast<std::uint16_t>(std::stoul(server.substr(colon + 1))),
                stun_port,
                my_id,
                peer_id,
                device_name);
            std::cout << "Connected via "
                      << (wan.is_direct_p2p ? "Direct QUIC P2P" : "E2EE Relay Fallback")
                      << " (" << wan.peer_endpoint << ")\n";

            securedrop::transfer::send_file(
                *wan.stream,
                my_id,
                device_name,
                pin,
                file_path,
                [](const securedrop::transfer::TransferProgress& p) {
                    std::cout << "\rSending (WAN) " << p.file_name << ": "
                              << p.bytes_transferred << "/" << p.total_bytes << " bytes" << std::flush;
                });
            std::cout << "\nWAN E2EE transfer complete and verified!\n";
            return 0;
        }

        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
