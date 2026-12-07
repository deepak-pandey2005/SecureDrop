#include "securedrop/server.hpp"

#include <csignal>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    securedrop::server::ServerConfig cfg;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--port" && i + 1 < argc) {
            cfg.tcp_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
        } else if (arg == "--stun-port" && i + 1 < argc) {
            cfg.udp_stun_port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
        } else if (arg == "--db" && i + 1 < argc) {
            cfg.db_path = argv[++i];
        }
    }

    securedrop::server::SecureDropServer server(cfg);
    std::cout << "securedrop-server listening: TCP=" << server.tcp_port()
              << " UDP_STUN=" << server.udp_port()
              << " DB=" << cfg.db_path << "\n";
    server.run_blocking();
    return 0;
}
