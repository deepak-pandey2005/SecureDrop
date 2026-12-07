#include "securedrop/server_storage.hpp"
#include "securedrop/crypto.hpp"

#include <sodium.h>
#include <sqlite3.h>

#include <array>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace securedrop::server {
namespace {

std::int64_t current_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string random_hex_token() {
    std::array<std::uint8_t, 24> raw{};
    randombytes_buf(raw.data(), raw.size());
    std::ostringstream oss;
    for (auto b : raw) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

std::string to_hex(const proto::TransferId& id) {
    std::ostringstream oss;
    for (auto b : id) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

proto::TransferId from_hex(const char* hex_str) {
    proto::TransferId id{};
    if (!hex_str || std::strlen(hex_str) != 32) {
        return id;
    }
    for (std::size_t i = 0; i < 16; ++i) {
        unsigned int byte = 0;
        std::sscanf(hex_str + i * 2, "%2x", &byte);
        id[i] = static_cast<std::uint8_t>(byte);
    }
    return id;
}

class StmtGuard {
public:
    StmtGuard(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
            throw StorageError(std::string("sqlite3_prepare_v2 failed: ") + sqlite3_errmsg(db));
        }
    }
    ~StmtGuard() {
        if (stmt_) {
            sqlite3_finalize(stmt_);
        }
    }
    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;

    sqlite3_stmt* get() const noexcept { return stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

} // namespace

ServerStorage::ServerStorage(const std::filesystem::path& db_path) {
    crypto::init_crypto();
    if (db_path.has_parent_path()) {
        std::filesystem::create_directories(db_path.parent_path());
    }
    if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "unknown";
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw StorageError("sqlite3_open failed: " + err);
    }

    exec("PRAGMA journal_mode=WAL;");
    exec("PRAGMA foreign_keys=ON;");
    exec(R"SQL(
        CREATE TABLE IF NOT EXISTS accounts (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL REFERENCES accounts(username) ON DELETE CASCADE,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS offline_drops (
            drop_id TEXT PRIMARY KEY,
            owner_username TEXT NOT NULL,
            burn_after_download INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            opaque_blob BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transfer_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL REFERENCES accounts(username) ON DELETE CASCADE,
            transfer_id TEXT NOT NULL,
            encrypted_metadata BLOB NOT NULL,
            status TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
    )SQL");
}

ServerStorage::~ServerStorage() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void ServerStorage::exec(const char* sql) {
    char* errmsg = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : "sqlite3_exec error";
        sqlite3_free(errmsg);
        throw StorageError(msg);
    }
}

bool ServerStorage::register_account(const std::string& username, const std::string& password) {
    std::lock_guard lock(mu_);
    std::array<char, crypto_pwhash_STRBYTES> hash{};
    if (crypto_pwhash_str(
            hash.data(),
            password.c_str(),
            password.size(),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        throw StorageError("crypto_pwhash_str failed");
    }

    StmtGuard stmt(db_, "INSERT INTO accounts(username, password_hash, created_at) VALUES(?, ?, ?);");
    sqlite3_bind_text(stmt.get(), 1, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, hash.data(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 3, current_epoch());

    const int rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_CONSTRAINT) {
        return false;
    }
    if (rc != SQLITE_DONE) {
        throw StorageError(std::string("register_account failed: ") + sqlite3_errmsg(db_));
    }
    return true;
}

std::optional<std::string> ServerStorage::login(
    const std::string& username,
    const std::string& password) {
    std::lock_guard lock(mu_);
    std::string stored_hash;
    {
        StmtGuard stmt(db_, "SELECT password_hash FROM accounts WHERE username = ?;");
        sqlite3_bind_text(
            stmt.get(), 1, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        const auto* txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        stored_hash = txt ? txt : "";
    }

    if (crypto_pwhash_str_verify(stored_hash.c_str(), password.c_str(), password.size()) != 0) {
        return std::nullopt;
    }

    const auto token = random_hex_token();
    StmtGuard ins(db_, "INSERT INTO sessions(token, username, created_at) VALUES(?, ?, ?);");
    sqlite3_bind_text(ins.get(), 1, token.c_str(), static_cast<int>(token.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(ins.get(), 2, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(ins.get(), 3, current_epoch());
    if (sqlite3_step(ins.get()) != SQLITE_DONE) {
        throw StorageError("failed to persist session token");
    }
    return token;
}

std::optional<std::string> ServerStorage::authenticate(const std::string& session_token) {
    std::lock_guard lock(mu_);
    StmtGuard stmt(db_, "SELECT username FROM sessions WHERE token = ?;");
    sqlite3_bind_text(
        stmt.get(),
        1,
        session_token.c_str(),
        static_cast<int>(session_token.size()),
        SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return std::nullopt;
    }
    const auto* txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
    return txt ? std::optional<std::string>(txt) : std::nullopt;
}

void ServerStorage::store_offline_drop(
    const std::string& owner_username,
    const std::string& drop_id,
    std::uint32_t ttl_seconds,
    bool burn_after_download,
    const std::vector<std::uint8_t>& opaque_blob,
    std::int64_t now_epoch) {
    std::lock_guard lock(mu_);
    const std::int64_t expires_at = now_epoch + static_cast<std::int64_t>(ttl_seconds);
    StmtGuard stmt(
        db_,
        "INSERT OR REPLACE INTO offline_drops(drop_id, owner_username, burn_after_download, expires_at, opaque_blob) "
        "VALUES(?, ?, ?, ?, ?);");
    sqlite3_bind_text(stmt.get(), 1, drop_id.c_str(), static_cast<int>(drop_id.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(
        stmt.get(), 2, owner_username.c_str(), static_cast<int>(owner_username.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 3, burn_after_download ? 1 : 0);
    sqlite3_bind_int64(stmt.get(), 4, expires_at);
    sqlite3_bind_blob(
        stmt.get(),
        5,
        opaque_blob.data(),
        static_cast<int>(opaque_blob.size()),
        SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        throw StorageError(std::string("store_offline_drop failed: ") + sqlite3_errmsg(db_));
    }
}

std::optional<std::vector<std::uint8_t>> ServerStorage::fetch_offline_drop(
    const std::string& drop_id,
    std::int64_t now_epoch) {
    std::lock_guard lock(mu_);
    exec("BEGIN IMMEDIATE;");
    try {
        bool burn = false;
        std::int64_t expires_at = 0;
        std::vector<std::uint8_t> blob;
        bool found = false;

        {
            StmtGuard stmt(
                db_,
                "SELECT burn_after_download, expires_at, opaque_blob FROM offline_drops WHERE drop_id = ?;");
            sqlite3_bind_text(
                stmt.get(), 1, drop_id.c_str(), static_cast<int>(drop_id.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
                found = true;
                burn = sqlite3_column_int(stmt.get(), 0) != 0;
                expires_at = sqlite3_column_int64(stmt.get(), 1);
                const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt.get(), 2));
                const int len = sqlite3_column_bytes(stmt.get(), 2);
                if (ptr && len > 0) {
                    blob.assign(ptr, ptr + len);
                }
            }
        }

        if (!found) {
            exec("COMMIT;");
            return std::nullopt;
        }

        if (expires_at <= now_epoch || burn) {
            StmtGuard del(db_, "DELETE FROM offline_drops WHERE drop_id = ?;");
            sqlite3_bind_text(
                del.get(), 1, drop_id.c_str(), static_cast<int>(drop_id.size()), SQLITE_TRANSIENT);
            sqlite3_step(del.get());
        }

        exec("COMMIT;");
        if (expires_at <= now_epoch) {
            return std::nullopt;
        }
        return blob;
    } catch (...) {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

int ServerStorage::purge_expired_drops(std::int64_t now_epoch) {
    std::lock_guard lock(mu_);
    StmtGuard stmt(db_, "DELETE FROM offline_drops WHERE expires_at <= ?;");
    sqlite3_bind_int64(stmt.get(), 1, now_epoch);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        throw StorageError("purge_expired_drops failed");
    }
    return sqlite3_changes(db_);
}

void ServerStorage::add_history(const std::string& username, const proto::HistoryEntry& entry) {
    std::lock_guard lock(mu_);
    const auto tid_hex = to_hex(entry.transfer_id);
    StmtGuard stmt(
        db_,
        "INSERT INTO transfer_history(username, transfer_id, encrypted_metadata, status, created_at) "
        "VALUES(?, ?, ?, ?, ?);");
    sqlite3_bind_text(
        stmt.get(), 1, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(
        stmt.get(), 2, tid_hex.c_str(), static_cast<int>(tid_hex.size()), SQLITE_TRANSIENT);
    sqlite3_bind_blob(
        stmt.get(),
        3,
        entry.encrypted_metadata.data(),
        static_cast<int>(entry.encrypted_metadata.size()),
        SQLITE_TRANSIENT);
    sqlite3_bind_text(
        stmt.get(),
        4,
        entry.status.c_str(),
        static_cast<int>(entry.status.size()),
        SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 5, entry.created_at);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        throw StorageError("add_history failed");
    }
}

std::vector<proto::HistoryEntry> ServerStorage::get_history(const std::string& username) {
    std::lock_guard lock(mu_);
    StmtGuard stmt(
        db_,
        "SELECT transfer_id, encrypted_metadata, status, created_at "
        "FROM transfer_history WHERE username = ? ORDER BY id DESC LIMIT 100;");
    sqlite3_bind_text(
        stmt.get(), 1, username.c_str(), static_cast<int>(username.size()), SQLITE_TRANSIENT);

    std::vector<proto::HistoryEntry> out;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        proto::HistoryEntry e;
        const auto* tid = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
        e.transfer_id = from_hex(tid);

        const auto* meta_ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt.get(), 1));
        const int meta_len = sqlite3_column_bytes(stmt.get(), 1);
        if (meta_ptr && meta_len > 0) {
            e.encrypted_metadata.assign(meta_ptr, meta_ptr + meta_len);
        }

        const auto* status_txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 2));
        e.status = status_txt ? status_txt : "";
        e.created_at = sqlite3_column_int64(stmt.get(), 3);
        out.push_back(std::move(e));
    }
    return out;
}

} // namespace securedrop::server
