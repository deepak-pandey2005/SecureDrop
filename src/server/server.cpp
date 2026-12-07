#include "securedrop/server.hpp"

#include <asio.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <deque>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace securedrop::server {
namespace {

std::int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct DeviceIdHash {
    std::size_t operator()(const proto::TransferId& id) const noexcept {
        std::size_t h = 0;
        for (auto b : id) {
            h = (h * 131) ^ b;
        }
        return h;
    }
};

struct PeerEntry {
    std::string public_ip;
    std::uint16_t listen_port = 0;
    std::weak_ptr<class ClientSession> session;
};

class ClientSession;

struct ServerState {
    explicit ServerState(const std::filesystem::path& db_path) : storage(db_path) {}

    ServerStorage storage;
    std::mutex peers_mu;
    std::unordered_map<proto::TransferId, PeerEntry, DeviceIdHash> peers;
};

class ClientSession : public std::enable_shared_from_this<ClientSession> {
public:
    ClientSession(asio::ip::tcp::socket sock, std::shared_ptr<ServerState> state)
        : sock_(std::move(sock)), state_(std::move(state)) {}

    void start() { read_header(); }

    void send_message(const proto::Message& msg) {
        auto bytes = proto::encode_frame(msg);
        asio::post(sock_.get_executor(), [self = shared_from_this(), bytes = std::move(bytes)]() mutable {
            const bool writing = !self->write_queue_.empty();
            self->write_queue_.push_back(std::move(bytes));
            if (!writing) {
                self->do_write();
            }
        });
    }

private:
    void read_header() {
        asio::async_read(
            sock_,
            asio::buffer(hdr_buf_),
            [self = shared_from_this()](const asio::error_code& ec, std::size_t) {
                if (ec) {
                    self->cleanup();
                    return;
                }
                try {
                    const auto len = proto::parse_frame_length(self->hdr_buf_);
                    self->body_buf_.resize(len);
                    self->read_body();
                } catch (...) {
                    self->cleanup();
                }
            });
    }

    void read_body() {
        asio::async_read(
            sock_,
            asio::buffer(body_buf_),
            [self = shared_from_this()](const asio::error_code& ec, std::size_t) {
                if (ec) {
                    self->cleanup();
                    return;
                }
                try {
                    const auto msg = proto::decode_body(self->body_buf_);
                    self->handle_message(msg);
                    self->read_header();
                } catch (const std::exception& ex) {
                    self->send_message(proto::ErrorMsg{ex.what()});
                    self->cleanup();
                }
            });
    }

    void do_write() {
        asio::async_write(
            sock_,
            asio::buffer(write_queue_.front()),
            [self = shared_from_this()](const asio::error_code& ec, std::size_t) {
                if (ec) {
                    self->cleanup();
                    return;
                }
                self->write_queue_.pop_front();
                if (!self->write_queue_.empty()) {
                    self->do_write();
                }
            });
    }

    void cleanup() {
        if (registered_device_) {
            std::lock_guard lock(state_->peers_mu);
            state_->peers.erase(*registered_device_);
            registered_device_.reset();
        }
        asio::error_code ec;
        sock_.close(ec);
    }

    void handle_message(const proto::Message& msg) {
        if (const auto* reg = std::get_if<proto::RegisterAccountMsg>(&msg)) {
            const bool ok = state_->storage.register_account(reg->username, reg->password);
            if (!ok) {
                send_message(proto::AuthResultMsg{false, "", "username already exists"});
                return;
            }
            const auto tok = state_->storage.login(reg->username, reg->password);
            send_message(proto::AuthResultMsg{tok.has_value(), tok.value_or(""), "registered"});
        } else if (const auto* login = std::get_if<proto::LoginAccountMsg>(&msg)) {
            const auto tok = state_->storage.login(login->username, login->password);
            send_message(proto::AuthResultMsg{
                tok.has_value(),
                tok.value_or(""),
                tok ? "authenticated" : "invalid credentials"});
        } else if (const auto* peer = std::get_if<proto::PeerRegisterMsg>(&msg)) {
            if (!peer->session_token.empty() && !state_->storage.authenticate(peer->session_token)) {
                send_message(proto::ErrorMsg{"invalid session token"});
                return;
            }
            asio::error_code ec;
            const auto remote_ip = sock_.remote_endpoint(ec).address().to_string();
            {
                std::lock_guard lock(state_->peers_mu);
                state_->peers[peer->device_id] = PeerEntry{
                    .public_ip = remote_ip,
                    .listen_port = peer->listen_port,
                    .session = weak_from_this(),
                };
            }
            registered_device_ = peer->device_id;
            send_message(proto::EndpointResponseMsg{
                .target_device_id = peer->device_id,
                .found = true,
                .public_ip = remote_ip,
                .public_port = peer->listen_port,
            });
        } else if (const auto* q = std::get_if<proto::EndpointQueryMsg>(&msg)) {
            std::lock_guard lock(state_->peers_mu);
            auto it = state_->peers.find(q->target_device_id);
            if (it == state_->peers.end() || it->second.session.expired()) {
                send_message(proto::EndpointResponseMsg{q->target_device_id, false, "", 0});
            } else {
                send_message(proto::EndpointResponseMsg{
                    q->target_device_id,
                    true,
                    it->second.public_ip,
                    it->second.listen_port,
                });
            }
        } else if (const auto* relay = std::get_if<proto::RelayForwardMsg>(&msg)) {
            std::shared_ptr<ClientSession> target;
            {
                std::lock_guard lock(state_->peers_mu);
                auto it = state_->peers.find(relay->to_device_id);
                if (it != state_->peers.end()) {
                    target = it->second.session.lock();
                }
            }
            if (target) {
                target->send_message(*relay);
            } else {
                send_message(proto::ErrorMsg{"relay target peer is offline"});
            }
        } else if (const auto* up = std::get_if<proto::OfflineDropUploadMsg>(&msg)) {
            const auto user = state_->storage.authenticate(up->session_token);
            if (!user) {
                send_message(proto::ErrorMsg{"authentication required for offline drop upload"});
                return;
            }
            state_->storage.store_offline_drop(
                *user,
                up->drop_id,
                up->ttl_seconds,
                up->burn_after_download,
                up->opaque_blob,
                now_epoch());
            send_message(proto::OfflineDropResultMsg{up->drop_id, true, {}});
        } else if (const auto* fetch = std::get_if<proto::OfflineDropFetchMsg>(&msg)) {
            const auto blob = state_->storage.fetch_offline_drop(fetch->drop_id, now_epoch());
            send_message(proto::OfflineDropResultMsg{
                fetch->drop_id,
                blob.has_value(),
                blob.value_or(std::vector<std::uint8_t>{}),
            });
        } else if (const auto* hadd = std::get_if<proto::HistoryAddMsg>(&msg)) {
            const auto user = state_->storage.authenticate(hadd->session_token);
            if (!user) {
                send_message(proto::ErrorMsg{"authentication required"});
                return;
            }
            state_->storage.add_history(*user, hadd->entry);
            send_message(proto::HistoryResponseMsg{{hadd->entry}});
        } else if (const auto* hq = std::get_if<proto::HistoryQueryMsg>(&msg)) {
            const auto user = state_->storage.authenticate(hq->session_token);
            if (!user) {
                send_message(proto::ErrorMsg{"authentication required"});
                return;
            }
            send_message(proto::HistoryResponseMsg{state_->storage.get_history(*user)});
        } else {
            send_message(proto::ErrorMsg{"unsupported message for server"});
        }
    }

    asio::ip::tcp::socket sock_;
    std::shared_ptr<ServerState> state_;
    std::array<std::uint8_t, 4> hdr_buf_{};
    std::vector<std::uint8_t> body_buf_;
    std::deque<std::vector<std::uint8_t>> write_queue_;
    std::optional<proto::TransferId> registered_device_;
};

} // namespace

struct SecureDropServer::Impl {
    Impl(ServerConfig cfg)
        : config(std::move(cfg)),
          state(std::make_shared<ServerState>(config.db_path)),
          acceptor(io, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), config.tcp_port)),
          udp_sock(io, asio::ip::udp::endpoint(asio::ip::udp::v4(), config.udp_stun_port)),
          cleanup_timer(io) {}

    void start_accept() {
        acceptor.async_accept([this](const asio::error_code& ec, asio::ip::tcp::socket sock) {
            if (!ec) {
                std::make_shared<ClientSession>(std::move(sock), state)->start();
            }
            if (!stopped) {
                start_accept();
            }
        });
    }

    void start_stun_reflector() {
        udp_sock.async_receive_from(
            asio::buffer(stun_buf),
            stun_remote,
            [this](const asio::error_code& ec, std::size_t) {
                if (!ec) {
                    const std::string reply = "SDSTUN1|" + stun_remote.address().to_string() + "|" +
                                              std::to_string(stun_remote.port());
                    asio::error_code send_ec;
                    udp_sock.send_to(asio::buffer(reply), stun_remote, 0, send_ec);
                }
                if (!stopped) {
                    start_stun_reflector();
                }
            });
    }

    void schedule_cleanup() {
        cleanup_timer.expires_after(std::chrono::seconds(60));
        cleanup_timer.async_wait([this](const asio::error_code& ec) {
            if (!ec && !stopped) {
                state->storage.purge_expired_drops(now_epoch());
                schedule_cleanup();
            }
        });
    }

    ServerConfig config;
    std::shared_ptr<ServerState> state;
    asio::io_context io;
    asio::ip::tcp::acceptor acceptor;
    asio::ip::udp::socket udp_sock;
    asio::steady_timer cleanup_timer;
    std::array<char, 256> stun_buf{};
    asio::ip::udp::endpoint stun_remote;
    std::atomic<bool> stopped{false};
    std::jthread io_thread;
};

SecureDropServer::SecureDropServer(ServerConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {}

SecureDropServer::~SecureDropServer() {
    stop();
}

void SecureDropServer::start() {
    impl_->start_accept();
    impl_->start_stun_reflector();
    impl_->schedule_cleanup();
    impl_->io_thread = std::jthread([this]() { impl_->io.run(); });
}

void SecureDropServer::run_blocking() {
    impl_->start_accept();
    impl_->start_stun_reflector();
    impl_->schedule_cleanup();
    impl_->io.run();
}

void SecureDropServer::stop() {
    if (!impl_->stopped.exchange(true)) {
        asio::post(impl_->io, [this]() {
            asio::error_code ec;
            impl_->acceptor.close(ec);
            impl_->udp_sock.close(ec);
            impl_->cleanup_timer.cancel();
            impl_->io.stop();
        });
        if (impl_->io_thread.joinable()) {
            impl_->io_thread.join();
        }
    }
}

std::uint16_t SecureDropServer::tcp_port() const noexcept {
    return impl_->acceptor.local_endpoint().port();
}

std::uint16_t SecureDropServer::udp_port() const noexcept {
    return impl_->udp_sock.local_endpoint().port();
}

} // namespace securedrop::server
