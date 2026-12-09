#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Progress callback invoked from C++ during send/receive transfers.
typedef void (*sd_progress_cb)(uint64_t bytes_transferred, uint64_t total_bytes, void* user_data);

/// Free a heap-allocated C string returned by SecureDrop FFI functions.
void sd_free_string(char* ptr);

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

/// Discover nearby LAN peers for `timeout_ms`.
/// Returns a newly allocated JSON string `[{"device_id":...,"device_name":...,"address":...,"port":...}]`.
/// Caller must free with `sd_free_string()`. Returns NULL on error.
char* sd_discover_lan(uint32_t timeout_ms, char* err_buf, uint32_t err_buf_len);

/// Probe a SecureDrop STUN-like UDP reflector to learn our public IP:port.
/// Returns a newly allocated string `"<ip>:<port>"` (free with `sd_free_string()`), or NULL on error.
char* sd_stun_probe(
    const char* server_host,
    uint16_t stun_udp_port,
    char* err_buf,
    uint32_t err_buf_len);

/// Encrypt `file_path` client-side with `pin` and upload to `securedrop-server` as an offline drop.
/// Returns 0 on success, non-zero on error.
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
    uint32_t err_buf_len);

/// Fetch an offline drop from `securedrop-server` and decrypt it client-side with `pin` into `output_path`.
/// Returns 0 on success, non-zero on error.
int sd_drop_fetch(
    const char* server_host,
    uint16_t server_port,
    const char* drop_id,
    const char* pin,
    const char* output_path,
    char* err_buf,
    uint32_t err_buf_len);

/// Send a file via `securedrop-server` zero-knowledge relay (`RelayPeerStream`).
int sd_wan_send(
    const char* server_host,
    uint16_t server_port,
    const char* my_id_label,
    const char* peer_id_label,
    const char* pin,
    const char* file_path,
    sd_progress_cb progress_cb,
    void* user_data,
    char* err_buf,
    uint32_t err_buf_len);

/// Receive a file via `securedrop-server` zero-knowledge relay (`RelayPeerStream`).
int sd_wan_receive(
    const char* server_host,
    uint16_t server_port,
    const char* my_id_label,
    const char* peer_id_label,
    const char* pin,
    const char* output_dir,
    sd_progress_cb progress_cb,
    void* user_data,
    char* err_buf,
    uint32_t err_buf_len);

/// Append an encrypted transfer history entry for `username` on `securedrop-server`.
int sd_history_add(
    const char* server_host,
    uint16_t server_port,
    const char* username,
    const char* password,
    const char* metadata_json,
    const char* status,
    char* err_buf,
    uint32_t err_buf_len);

/// Query transfer history for `username` on `securedrop-server`.
/// Returns a newly allocated JSON array string (free with `sd_free_string()`), or NULL on error.
char* sd_history_query(
    const char* server_host,
    uint16_t server_port,
    const char* username,
    const char* password,
    char* err_buf,
    uint32_t err_buf_len);

#ifdef __cplusplus
}
#endif
