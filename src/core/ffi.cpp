#include "securedrop/ffi.h"

#include "securedrop/crypto.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <algorithm>
#include <cstring>
#include <exception>

namespace {

void write_err(char* buf, uint32_t buf_len, const char* msg) {
    if (!buf || buf_len == 0) {
        return;
    }
    const auto n = std::min<std::size_t>(std::strlen(msg), buf_len - 1);
    std::memcpy(buf, msg, n);
    buf[n] = '\0';
}

} // namespace

extern "C" {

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

} // extern "C"
