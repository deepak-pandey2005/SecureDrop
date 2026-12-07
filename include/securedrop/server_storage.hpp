#pragma once

#include "securedrop/proto.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

struct sqlite3;

namespace securedrop::server {

struct StorageError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// Thread-safe SQLite3 persistence for accounts, sessions, encrypted history, and TTL drops.
class ServerStorage {
public:
    explicit ServerStorage(const std::filesystem::path& db_path);
    ~ServerStorage();

    ServerStorage(const ServerStorage&) = delete;
    ServerStorage& operator=(const ServerStorage&) = delete;

    /// Register a new user account. Returns false if username already exists.
    bool register_account(const std::string& username, const std::string& password);

    /// Verify credentials and issue a new random session token (or std::nullopt on failure).
    std::optional<std::string> login(const std::string& username, const std::string& password);

    /// Resolve a session token to a username (or std::nullopt if invalid).
    std::optional<std::string> authenticate(const std::string& session_token);

    /// Store an offline encrypted drop with TTL and optional burn-after-download.
    void store_offline_drop(
        const std::string& owner_username,
        const std::string& drop_id,
        std::uint32_t ttl_seconds,
        bool burn_after_download,
        const std::vector<std::uint8_t>& opaque_blob,
        std::int64_t now_epoch);

    /// Fetch an offline drop if it exists and has not expired.
    /// Atomically deletes the drop if `burn_after_download` is set.
    std::optional<std::vector<std::uint8_t>> fetch_offline_drop(
        const std::string& drop_id,
        std::int64_t now_epoch);

    /// Delete all expired offline drops. Returns number of rows purged.
    int purge_expired_drops(std::int64_t now_epoch);

    /// Append an encrypted transfer history entry for `username`.
    void add_history(const std::string& username, const proto::HistoryEntry& entry);

    /// Retrieve transfer history entries for `username` (newest first).
    std::vector<proto::HistoryEntry> get_history(const std::string& username);

private:
    void exec(const char* sql);

    sqlite3* db_ = nullptr;
    std::mutex mu_;
};

} // namespace securedrop::server
