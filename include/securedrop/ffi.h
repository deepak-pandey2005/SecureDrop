#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Progress callback invoked from C++ during send/receive transfers.
typedef void (*sd_progress_cb)(uint64_t bytes_transferred, uint64_t total_bytes, void* user_data);

/// Send a file over QUIC (use_tcp = 0) or TCP (use_tcp = 1).
/// Returns 0 on success, non-zero on error (writes message into `err_buf` if non-null).
int sd_send_file(
    const char* host,
    uint16_t port,
    const char* pin,
    const char* file_path,
    int use_tcp,
    sd_progress_cb progress_cb,
    void* user_data,
    char* err_buf,
    uint32_t err_buf_len);

/// Receive a file over QUIC (use_tcp = 0) or TCP (use_tcp = 1).
/// Returns 0 on success, non-zero on error (writes message into `err_buf` if non-null).
int sd_receive_file(
    uint16_t port,
    const char* pin,
    const char* output_dir,
    int use_tcp,
    sd_progress_cb progress_cb,
    void* user_data,
    char* err_buf,
    uint32_t err_buf_len);

#ifdef __cplusplus
}
#endif
