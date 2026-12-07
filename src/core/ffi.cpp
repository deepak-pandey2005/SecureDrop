#include "securedrop/ffi.h"

#include "securedrop/client.hpp"
#include "securedrop/crypto.hpp"
#include "securedrop/discovery.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <sstream>
#include <string>

namespace {

void write_err(char* buf, uint32_t buf_len, const char* msg) {
    if (!buf || buf_len == 0) {
        return;
    }
    const auto n = std::min<std::size_t>(std::strlen(msg), buf_len - 1);
    std::memcpy(buf, msg, n);
    buf[n] = '\0';
}

char* alloc_c_str(const std::string& s) {
    auto* ptr = static_cast<char*>(std::malloc(s.size() + 1));
    if (!ptr) {
        return nullptr;
    }
    std::memcpy(ptr, s.data(), s.size());
    ptr[s.size()] = '\0';
    return ptr;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

} // namespace

extern "C" {

void sd_free_string(char* ptr) {
    std::free(ptr);
}

int sd_send_file(
    const char* host,
    uint16_t port,
    const char* pin,
    const char* file_path,
    int use_tcp,
    sd_progress_cb progress_cb,
    void* user_data,
    char* err_buf,
    uint32_t err_buf_len) {
    try {
        const auto kind = use_tcp ? securedrop::transport::TransportKind::Tcp
                                  : securedrop::transport::TransportKind::Quic;
        auto stream = securedrop::transport::connect_peer(host, port, kind);
        const auto dev_id = securedrop::crypto::random_id();
        securedrop::transfer::send_file(
            *stream,
            dev_id,
            "securedrop-flutter",
            pin,
            file_path,
            [progress_cb, user_data](const securedrop::transfer::TransferProgress& p) {
                if (progress_cb) {
                    progress_cb(p.bytes_transferred, p.total_bytes, user_data);
                }
            });
        return 0;
    } catch (const std::exception& ex) {
        write_err(err_buf, err_buf_len, ex.what());
        return -1;
    }
}

int sd_receive_file(
    uint16_t port,
    const char* pin,
    const char* output_dir,
    int use_tcp,
    sd_progress_cb progress_cb,
    void* user_data,
    char* err_buf,
    uint32_t err_buf_len) {
    try {
        const auto kind = use_tcp ? securedrop::transport::TransportKind::Tcp
                                  : securedrop::transport::TransportKind::Quic;
        auto stream = securedrop::transport::listen_and_accept(port, kind);
        const auto dev_id = securedrop::crypto::random_id();
        (void)securedrop::transfer::receive_file(
            *stream,
            dev_id,
            "securedrop-flutter",
            pin,
            output_dir,
            [progress_cb, user_data](const securedrop::transfer::TransferProgress& p) {
                if (progress_cb) {
                    progress_cb(p.bytes_transferred, p.total_bytes, user_data);
                }
            });
        return 0;
    } catch (const std::exception& ex) {
        write_err(err_buf, err_buf_len, ex.what());
        return -1;
    }
}

char* sd_discover_lan(uint32_t timeout_ms, char* err_buf, uint32_t err_buf_len) {
    try {
        securedrop::discovery::LanDiscovery disc;
        const auto peers = disc.browse(timeout_ms);
        std::ostringstream oss;
        oss << '[';
        for (std::size_t i = 0; i < peers.size(); ++i) {
            if (i > 0) {
                oss << ',';
            }
            oss << "{\"device_id\":\"" << json_escape(peers[i].device_id)
                << "\",\"device_name\":\"" << json_escape(peers[i].device_name)
                << "\",\"address\":\"" << json_escape(peers[i].address)
                << "\",\"port\":" << peers[i].port << '}';
        }
        oss << ']';
        return alloc_c_str(oss.str());
    } catch (const std::exception& ex) {
        write_err(err_buf, err_buf_len, ex.what());
        return nullptr;
    }
}

char* sd_stun_probe(
    const char* server_host,
    uint16_t stun_udp_port,
    char* err_buf,
    uint32_t err_buf_len) {
    try {
        const auto ep = securedrop::client::probe_public_endpoint(server_host, stun_udp_port);
        return alloc_c_str(ep.ip + ":" + std::to_string(ep.port));
    } catch (const std::exception& ex) {
        write_err(err_buf, err_buf_len, ex.what());
        return nullptr;
    }
}

int sd_drop_upload(
    const char* server_host,
    uint16_t server_port,
    const char* username,
    const char* password,
    const char* drop_id,
    const char* pin,
    const char* file_path,
    uint32_t ttl_seconds,
    int burn_after_download,
    char* err_buf,
    uint32_t err_buf_len) {
    try {
        securedrop::client::ServerClient cli(server_host, server_port);
        auto auth = cli.login(username, password);
        if (!auth.ok) {
            auth = cli.register_account(username, password);
        }
        if (!auth.ok) {
            write_err(err_buf, err_buf_len, auth.message.c_str());
            return -1;
        }
        const bool ok = cli.upload_encrypted_drop(
            auth.session_token,
            drop_id,
            pin,
            file_path,
            ttl_seconds,
            burn_after_download != 0);
        if (!ok) {
            write_err(err_buf, err_buf_len, "offline drop upload failed");
            return -1;
        }
        return 0;
    } catch (const std::exception& ex) {
        write_err(err_buf, err_buf_len, ex.what());
        return -1;
    }
}

int sd_drop_fetch(
    const char* server_host,
    uint16_t server_port,
    const char* drop_id,
    const char* pin,
    const char* output_path,
    char* err_buf,
    uint32_t err_buf_len) {
    try {
        securedrop::client::ServerClient cli(server_host, server_port);
        if (!cli.fetch_encrypted_drop(drop_id, pin, output_path)) {
            write_err(err_buf, err_buf_len, "drop not found or expired");
            return -1;
        }
        return 0;
    } catch (const std::exception& ex) {
        write_err(err_buf, err_buf_len, ex.what());
        return -1;
    }
}

} // extern "C"
