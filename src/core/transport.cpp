#include "securedrop/transport.hpp"

#include <asio.hpp>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <utility>
#include <vector>

namespace securedrop::transport {
namespace {

// ============================================================================
// TCP Fallback Transport (Asio)
// ============================================================================

class TcpPeerStream final : public PeerStream {
public:
    TcpPeerStream(std::unique_ptr<asio::io_context> io, asio::ip::tcp::socket sock)
        : io_(std::move(io)), sock_(std::move(sock)) {}

    ~TcpPeerStream() override { close(); }

    void write_frame(const proto::Message& msg) override {
        const auto bytes = proto::encode_frame(msg);
        asio::error_code ec;
        asio::write(sock_, asio::buffer(bytes), ec);
        if (ec) {
            throw TransportError("TCP write failed: " + ec.message());
        }
    }

    proto::Message read_frame() override {
        std::array<std::uint8_t, 4> hdr{};
        asio::error_code ec;
        asio::read(sock_, asio::buffer(hdr), ec);
        if (ec) {
            throw TransportError("TCP read header failed: " + ec.message());
        }
        const auto len = proto::parse_frame_length(hdr);
        std::vector<std::uint8_t> body(len);
        asio::read(sock_, asio::buffer(body), ec);
        if (ec) {
            throw TransportError("TCP read body failed: " + ec.message());
        }
        return proto::decode_body(body);
    }

    void close() override {
        asio::error_code ec;
        if (sock_.is_open()) {
            sock_.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
            sock_.close(ec);
        }
    }

private:
    std::unique_ptr<asio::io_context> io_;
    asio::ip::tcp::socket sock_;
};

// ============================================================================
// QUIC Transport (libngtcp2 + OpenSSL + Asio UDP)
// ============================================================================

constexpr std::uint8_t kAlpn[] = {12, 's', 'e', 'c', 'u', 'r', 'e', 'd', 'r', 'o', 'p', '/', '1'};

ngtcp2_tstamp now_ns() {
    const auto d = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<ngtcp2_tstamp>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(d).count());
}

void random_cid(ngtcp2_cid& cid, std::size_t len = 16) {
    cid.datalen = len;
    RAND_bytes(cid.data, static_cast<int>(len));
}

struct EphemeralCert {
    EVP_PKEY* pkey = nullptr;
    X509* x509 = nullptr;

    EphemeralCert() = default;
    EphemeralCert(const EphemeralCert&) = delete;
    EphemeralCert& operator=(const EphemeralCert&) = delete;
    EphemeralCert(EphemeralCert&& other) noexcept
        : pkey(std::exchange(other.pkey, nullptr)),
          x509(std::exchange(other.x509, nullptr)) {}
    EphemeralCert& operator=(EphemeralCert&& other) noexcept {
        if (this != &other) {
            if (x509) X509_free(x509);
            if (pkey) EVP_PKEY_free(pkey);
            pkey = std::exchange(other.pkey, nullptr);
            x509 = std::exchange(other.x509, nullptr);
        }
        return *this;
    }

    ~EphemeralCert() {
        if (x509) X509_free(x509);
        if (pkey) EVP_PKEY_free(pkey);
    }
};

EphemeralCert generate_ephemeral_cert() {
    EphemeralCert out;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(pctx, &out.pkey) <= 0) {
        if (pctx) EVP_PKEY_CTX_free(pctx);
        throw TransportError("failed to generate ECDSA P-256 keypair");
    }
    EVP_PKEY_CTX_free(pctx);

    out.x509 = X509_new();
    X509_set_version(out.x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(out.x509), 1);
    X509_gmtime_adj(X509_get_notBefore(out.x509), 0);
    X509_gmtime_adj(X509_get_notAfter(out.x509), 3600 * 24);
    X509_set_pubkey(out.x509, out.pkey);

    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(
        name,
        "CN",
        MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("securedrop.local"),
        -1,
        -1,
        0);
    X509_set_subject_name(out.x509, name);
    X509_set_issuer_name(out.x509, name);
    X509_NAME_free(name);
    if (X509_sign(out.x509, out.pkey, EVP_sha256()) <= 0) {
        throw TransportError("failed to sign ephemeral X509 cert");
    }
    return out;
}

int alpn_select_cb(
    SSL*,
    const unsigned char** out,
    unsigned char* outlen,
    const unsigned char* in,
    unsigned int inlen,
    void*) {
    if (SSL_select_next_proto(
            const_cast<unsigned char**>(out),
            outlen,
            kAlpn,
            sizeof(kAlpn),
            in,
            inlen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

class QuicPeerStream final : public PeerStream {
public:
    QuicPeerStream(
        asio::io_context& io,
        asio::ip::udp::socket sock,
        asio::ip::udp::endpoint remote_ep,
        bool is_client)
        : io_(std::make_unique<asio::io_context>()),
          sock_(std::move(sock)),
          remote_ep_(std::move(remote_ep)),
          is_client_(is_client) {
        (void)io;
        // Note: sock_ was constructed on caller's io_context; we use synchronous/non-blocking
        // poll on sock_ directly via native/asio blocking or poll for clean single-stream pump.
    }

    static std::unique_ptr<QuicPeerStream> create_client(
        const std::string& host,
        std::uint16_t port) {
        auto ctx = std::make_unique<asio::io_context>();
        asio::ip::udp::resolver resolver(*ctx);
        auto endpoints = resolver.resolve(asio::ip::udp::v4(), host, std::to_string(port));
        asio::ip::udp::endpoint remote = *endpoints.begin();

        asio::ip::udp::socket sock(*ctx, asio::ip::udp::v4());
        sock.connect(remote);

        auto stream = std::unique_ptr<QuicPeerStream>(
            new QuicPeerStream(std::move(ctx), std::move(sock), remote, true));
        stream->init_client();
        stream->complete_handshake();
        return stream;
    }

    static std::unique_ptr<QuicPeerStream> create_server(
        std::uint16_t port,
        const std::function<void(std::uint16_t)>& on_bound) {
        auto ctx = std::make_unique<asio::io_context>();
        asio::ip::udp::socket sock(*ctx, asio::ip::udp::endpoint(asio::ip::udp::v4(), port));
        const auto bound_port = sock.local_endpoint().port();
        if (on_bound) {
            on_bound(bound_port);
        }

        // Wait for first Initial packet to learn peer endpoint and DCID/SCID
        std::array<std::uint8_t, 2048> init_buf{};
        asio::ip::udp::endpoint remote;
        const std::size_t n = sock.receive_from(asio::buffer(init_buf), remote);
        sock.connect(remote);

        ngtcp2_pkt_hd hd{};
        if (ngtcp2_accept(&hd, init_buf.data(), n) < 0) {
            throw TransportError("invalid initial QUIC packet");
        }

        auto stream = std::unique_ptr<QuicPeerStream>(
            new QuicPeerStream(std::move(ctx), std::move(sock), remote, false));
        stream->init_server(hd);
        stream->feed_packet(std::span<const std::uint8_t>(init_buf.data(), n));
        stream->complete_handshake();
        return stream;
    }

    ~QuicPeerStream() override { close(); }

    void write_frame(const proto::Message& msg) override {
        auto bytes = proto::encode_frame(msg);
        const std::uint64_t end_offset = total_queued_ + bytes.size();
        pending_slices_.push_back(PendingSlice{
            .start_offset = total_queued_,
            .data = std::move(bytes),
        });
        total_queued_ = end_offset;
        pump_until([this, end_offset]() { return sent_offset_ >= end_offset; });
    }

    proto::Message read_frame() override {
        pump_until([this]() { return recv_buffer_.size() >= 4; });
        std::array<std::uint8_t, 4> hdr{};
        std::copy_n(recv_buffer_.begin(), 4, hdr.begin());
        const auto body_len = proto::parse_frame_length(hdr);

        pump_until([this, body_len]() { return recv_buffer_.size() >= 4 + body_len; });
        std::vector<std::uint8_t> body(body_len);
        std::copy_n(recv_buffer_.begin() + 4, body_len, body.begin());
        recv_buffer_.erase(
            recv_buffer_.begin(),
            recv_buffer_.begin() + static_cast<std::ptrdiff_t>(4 + body_len));
        return proto::decode_body(body);
    }

    void close() override {
        if (conn_ && !closed_) {
            closed_ = true;
            std::array<std::uint8_t, 1280> buf{};
            ngtcp2_path_storage ps{};
            ngtcp2_path_storage_zero(&ps);
            ngtcp2_pkt_info pi{};
            const auto n = ngtcp2_conn_write_connection_close(
                conn_,
                &ps.path,
                &pi,
                buf.data(),
                buf.size(),
                &last_err_,
                now_ns());
            if (n > 0) {
                asio::error_code ec;
                sock_.send(asio::buffer(buf.data(), static_cast<std::size_t>(n)), 0, ec);
            }
        }
        if (conn_) {
            ngtcp2_conn_del(conn_);
            conn_ = nullptr;
        }
        if (ossl_ctx_) {
            ngtcp2_crypto_ossl_ctx_del(ossl_ctx_);
            ossl_ctx_ = nullptr;
        }
        if (ssl_) {
            SSL_free(ssl_);
            ssl_ = nullptr;
        }
        if (ssl_ctx_) {
            SSL_CTX_free(ssl_ctx_);
            ssl_ctx_ = nullptr;
        }
        asio::error_code ec;
        if (sock_.is_open()) {
            sock_.close(ec);
        }
    }

private:
    QuicPeerStream(
        std::unique_ptr<asio::io_context> io,
        asio::ip::udp::socket sock,
        asio::ip::udp::endpoint remote_ep,
        bool is_client)
        : io_(std::move(io)),
          sock_(std::move(sock)),
          remote_ep_(std::move(remote_ep)),
          is_client_(is_client) {
        ngtcp2_ccerr_default(&last_err_);
    }

    static ngtcp2_conn* get_conn_cb(ngtcp2_crypto_conn_ref* ref) {
        return static_cast<QuicPeerStream*>(ref->user_data)->conn_;
    }

    static int recv_stream_data_cb(
        ngtcp2_conn*,
        std::uint32_t,
        std::int64_t stream_id,
        std::uint64_t offset,
        const std::uint8_t* data,
        std::size_t datalen,
        void* user_data,
        void*) {
        auto* self = static_cast<QuicPeerStream*>(user_data);
        if (self->stream_id_ < 0) {
            self->stream_id_ = stream_id;
        }
        if (stream_id == self->stream_id_ && datalen > 0) {
            if (offset != self->recv_offset_) {
                throw TransportError(
                    "unexpected stream offset: got=" + std::to_string(offset) +
                    " expected=" + std::to_string(self->recv_offset_));
            }
            self->recv_offset_ += datalen;
            self->recv_buffer_.insert(self->recv_buffer_.end(), data, data + datalen);
        }
        return 0;
    }

    static int acked_stream_data_offset_cb(
        ngtcp2_conn*,
        std::int64_t stream_id,
        std::uint64_t offset,
        std::uint64_t datalen,
        void* user_data,
        void*) {
        auto* self = static_cast<QuicPeerStream*>(user_data);
        if (stream_id == self->stream_id_) {
            const std::uint64_t ack_end = offset + datalen;
            while (!self->pending_slices_.empty()) {
                const auto& front = self->pending_slices_.front();
                if (front.start_offset + front.data.size() <= ack_end) {
                    self->pending_slices_.pop_front();
                } else {
                    break;
                }
            }
        }
        return 0;
    }

    static int handshake_completed_cb(ngtcp2_conn*, void* user_data) {
        static_cast<QuicPeerStream*>(user_data)->handshake_done_ = true;
        return 0;
    }

    static void rand_cb(std::uint8_t* dest, std::size_t destlen, const ngtcp2_rand_ctx*) {
        RAND_bytes(dest, static_cast<int>(destlen));
    }

    static int get_new_cid_cb(
        ngtcp2_conn*,
        ngtcp2_cid* cid,
        std::uint8_t* token,
        std::size_t cidlen,
        void*) {
        RAND_bytes(cid->data, static_cast<int>(cidlen));
        cid->datalen = cidlen;
        RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN);
        return 0;
    }

    void setup_path(ngtcp2_path& path) {
        const auto local = sock_.local_endpoint();
        local_addr_.sin_family = AF_INET;
        local_addr_.sin_port = htons(local.port());
        local_addr_.sin_addr.s_addr = htonl(local.address().to_v4().to_uint());

        remote_addr_.sin_family = AF_INET;
        remote_addr_.sin_port = htons(remote_ep_.port());
        remote_addr_.sin_addr.s_addr = htonl(remote_ep_.address().to_v4().to_uint());

        path.local.addr = reinterpret_cast<sockaddr*>(&local_addr_);
        path.local.addrlen = sizeof(local_addr_);
        path.remote.addr = reinterpret_cast<sockaddr*>(&remote_addr_);
        path.remote.addrlen = sizeof(remote_addr_);
    }

    void setup_common_callbacks(ngtcp2_callbacks& cb, bool client) {
        if (client) {
            cb.client_initial = ngtcp2_crypto_client_initial_cb;
        } else {
            cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
        }
        cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        cb.encrypt = ngtcp2_crypto_encrypt_cb;
        cb.decrypt = ngtcp2_crypto_decrypt_cb;
        cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
        cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
        cb.update_key = ngtcp2_crypto_update_key_cb;
        cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        cb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
        cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
        cb.recv_stream_data = recv_stream_data_cb;
        cb.acked_stream_data_offset = acked_stream_data_offset_cb;
        cb.handshake_completed = handshake_completed_cb;
        cb.rand = rand_cb;
        cb.get_new_connection_id = get_new_cid_cb;
    }

    void setup_settings(ngtcp2_settings& settings, ngtcp2_transport_params& params) {
        ngtcp2_settings_default(&settings);
        settings.initial_ts = now_ns();
        settings.max_tx_udp_payload_size = 1200;

        ngtcp2_transport_params_default(&params);
        params.initial_max_streams_bidi = 16;
        params.initial_max_streams_uni = 16;
        params.initial_max_stream_data_bidi_local = 4 * 1024 * 1024;
        params.initial_max_stream_data_bidi_remote = 4 * 1024 * 1024;
        params.initial_max_data = 16 * 1024 * 1024;
        params.max_idle_timeout = 30 * NGTCP2_SECONDS;
    }

    void attach_ossl_ssl() {
        static std::once_flag ossl_init_once;
        std::call_once(ossl_init_once, []() { ngtcp2_crypto_ossl_init(); });

        SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx_, TLS1_3_VERSION);

        ssl_ = SSL_new(ssl_ctx_);
        conn_ref_.get_conn = get_conn_cb;
        conn_ref_.user_data = this;

        if (ngtcp2_crypto_ossl_ctx_new(&ossl_ctx_, ssl_) != 0) {
            throw TransportError("ngtcp2_crypto_ossl_ctx_new failed");
        }
        SSL_set_app_data(ssl_, &conn_ref_);
        if (is_client_) {
            SSL_set_connect_state(ssl_);
            SSL_set_alpn_protos(ssl_, kAlpn, sizeof(kAlpn));
        } else {
            SSL_set_accept_state(ssl_);
        }
        const int cfg_rv = is_client_
                               ? ngtcp2_crypto_ossl_configure_client_session(ssl_)
                               : ngtcp2_crypto_ossl_configure_server_session(ssl_);
        if (cfg_rv != 0) {
            throw TransportError("ngtcp2_crypto_ossl_configure_*_session failed");
        }
        ngtcp2_conn_set_tls_native_handle(conn_, ossl_ctx_);
    }

    void init_client() {
        ssl_ctx_ = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_NONE, nullptr);

        ngtcp2_callbacks cb{};
        setup_common_callbacks(cb, true);

        ngtcp2_settings settings{};
        ngtcp2_transport_params params{};
        setup_settings(settings, params);

        ngtcp2_path path{};
        setup_path(path);

        ngtcp2_cid dcid{}, scid{};
        random_cid(dcid);
        random_cid(scid);

        if (ngtcp2_conn_client_new(
                &conn_,
                &dcid,
                &scid,
                &path,
                NGTCP2_PROTO_VER_V1,
                &cb,
                &settings,
                &params,
                nullptr,
                this) != 0) {
            throw TransportError("ngtcp2_conn_client_new failed");
        }
        attach_ossl_ssl();
    }

    void init_server(const ngtcp2_pkt_hd& hd) {
        cert_ = generate_ephemeral_cert();
        ssl_ctx_ = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ssl_ctx_, cert_.x509);
        SSL_CTX_use_PrivateKey(ssl_ctx_, cert_.pkey);
        SSL_CTX_set_alpn_select_cb(ssl_ctx_, alpn_select_cb, nullptr);

        ngtcp2_callbacks cb{};
        setup_common_callbacks(cb, false);

        ngtcp2_settings settings{};
        ngtcp2_transport_params params{};
        setup_settings(settings, params);
        params.original_dcid = hd.dcid;
        params.original_dcid_present = 1;

        ngtcp2_path path{};
        setup_path(path);

        ngtcp2_cid scid{};
        random_cid(scid);

        if (ngtcp2_conn_server_new(
                &conn_,
                &hd.scid,
                &scid,
                &path,
                hd.version,
                &cb,
                &settings,
                &params,
                nullptr,
                this) != 0) {
            throw TransportError("ngtcp2_conn_server_new failed");
        }
        attach_ossl_ssl();
    }

    void complete_handshake() {
        pump_until([this]() { return handshake_done_; });
        if (is_client_) {
            if (ngtcp2_conn_open_bidi_stream(conn_, &stream_id_, nullptr) != 0) {
                throw TransportError("failed to open QUIC bidirectional stream");
            }
        }
    }

    void feed_packet(std::span<const std::uint8_t> pkt) {
        ngtcp2_path path{};
        setup_path(path);
        ngtcp2_pkt_info pi{};
        const int rv = ngtcp2_conn_read_pkt(
            conn_,
            &path,
            &pi,
            pkt.data(),
            pkt.size(),
            now_ns());
        if (rv < 0 && rv != NGTCP2_ERR_DRAINING) {
            const unsigned long ossl_err = ERR_get_error();
            std::string extra;
            if (ossl_err != 0) {
                char ebuf[256]{};
                ERR_error_string_n(ossl_err, ebuf, sizeof(ebuf));
                extra = std::string(" (openssl: ") + ebuf + ")";
            }
            throw TransportError(
                std::string("ngtcp2_conn_read_pkt failed: ") + ngtcp2_strerror(rv) + extra);
        }
    }

    void flush_outgoing() {
        std::array<std::uint8_t, 1280> out{};
        ngtcp2_path_storage ps{};
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_pkt_info pi{};

        for (;;) {
            const std::uint8_t* data_ptr = nullptr;
            std::size_t data_len = 0;
            std::int64_t sid = -1;

            if (handshake_done_ && stream_id_ >= 0 && sent_offset_ < total_queued_) {
                for (const auto& slice : pending_slices_) {
                    const std::uint64_t slice_end = slice.start_offset + slice.data.size();
                    if (sent_offset_ >= slice.start_offset && sent_offset_ < slice_end) {
                        const std::size_t rel = static_cast<std::size_t>(sent_offset_ - slice.start_offset);
                        data_ptr = slice.data.data() + rel;
                        data_len = slice.data.size() - rel;
                        sid = stream_id_;
                        break;
                    }
                }
            }

            ngtcp2_ssize wdatalen = 0;
            const ngtcp2_ssize n = ngtcp2_conn_write_stream(
                conn_,
                &ps.path,
                &pi,
                out.data(),
                out.size(),
                &wdatalen,
                NGTCP2_WRITE_STREAM_FLAG_NONE,
                sid,
                data_ptr,
                data_len,
                now_ns());

            if (wdatalen > 0) {
                sent_offset_ += static_cast<std::uint64_t>(wdatalen);
            }
            if (n > 0) {
                asio::error_code ec;
                sock_.send(asio::buffer(out.data(), static_cast<std::size_t>(n)), 0, ec);
                if (ec) {
                    throw TransportError("UDP send failed: " + ec.message());
                }
            } else if (n == 0) {
                break;
            } else if (n == NGTCP2_ERR_WRITE_MORE) {
                continue;
            } else {
                throw TransportError(
                    std::string("ngtcp2_conn_write_stream failed: ") + ngtcp2_strerror(static_cast<int>(n)));
            }
        }
    }

    template <typename Pred>
    void pump_until(Pred&& done) {
        while (!done()) {
            flush_outgoing();
            if (done()) {
                break;
            }
            // Wait briefly for incoming UDP packet or expiry
            sock_.non_blocking(true);
            std::array<std::uint8_t, 2048> in{};
            asio::error_code ec;
            const std::size_t n = sock_.receive(asio::buffer(in), 0, ec);
            sock_.non_blocking(false);

            if (!ec && n > 0) {
                feed_packet(std::span<const std::uint8_t>(in.data(), n));
            } else if (ec == asio::error::would_block || ec == asio::error::try_again) {
                // Wait up to 2ms for socket readability using poll/select via asio::wait
                asio::steady_timer timer(*io_, std::chrono::milliseconds(2));
                bool readable = false;
                sock_.async_wait(
                    asio::ip::udp::socket::wait_read,
                    [&](const asio::error_code& wec) {
                        if (!wec) readable = true;
                        timer.cancel();
                    });
                timer.async_wait([&](const asio::error_code& tec) {
                    if (!tec) sock_.cancel();
                });
                io_->restart();
                io_->run();

                if (readable) {
                    const std::size_t rn = sock_.receive(asio::buffer(in), 0, ec);
                    if (!ec && rn > 0) {
                        feed_packet(std::span<const std::uint8_t>(in.data(), rn));
                    }
                }
                ngtcp2_conn_handle_expiry(conn_, now_ns());
            } else {
                throw TransportError("UDP receive failed: " + ec.message());
            }
        }
        flush_outgoing();
    }

    std::unique_ptr<asio::io_context> io_;
    asio::ip::udp::socket sock_;
    asio::ip::udp::endpoint remote_ep_;
    sockaddr_in local_addr_{};
    sockaddr_in remote_addr_{};
    bool is_client_ = false;
    bool handshake_done_ = false;
    bool closed_ = false;
    std::int64_t stream_id_ = -1;
    std::uint64_t recv_offset_ = 0;

    EphemeralCert cert_;
    SSL_CTX* ssl_ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    ngtcp2_crypto_ossl_ctx* ossl_ctx_ = nullptr;
    ngtcp2_conn* conn_ = nullptr;
    ngtcp2_crypto_conn_ref conn_ref_{};
    ngtcp2_ccerr last_err_{};

    struct PendingSlice {
        std::uint64_t start_offset = 0;
        std::vector<std::uint8_t> data;
    };

    std::deque<PendingSlice> pending_slices_;
    std::uint64_t total_queued_ = 0;
    std::uint64_t sent_offset_ = 0;
    std::deque<std::uint8_t> recv_buffer_;
};

} // namespace

std::unique_ptr<PeerStream> connect_peer(
    const std::string& host,
    std::uint16_t port,
    TransportKind kind) {
    if (kind == TransportKind::Quic) {
        return QuicPeerStream::create_client(host, port);
    }
    auto io = std::make_unique<asio::io_context>();
    asio::ip::tcp::resolver resolver(*io);
    auto endpoints = resolver.resolve(host, std::to_string(port));
    asio::ip::tcp::socket sock(*io);
    asio::connect(sock, endpoints);
    return std::make_unique<TcpPeerStream>(std::move(io), std::move(sock));
}

std::unique_ptr<PeerStream> listen_and_accept(
    std::uint16_t port,
    TransportKind kind,
    const std::function<void(std::uint16_t)>& on_bound) {
    if (kind == TransportKind::Quic) {
        return QuicPeerStream::create_server(port, on_bound);
    }
    auto io = std::make_unique<asio::io_context>();
    asio::ip::tcp::acceptor acceptor(*io, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), port));
    if (on_bound) {
        on_bound(acceptor.local_endpoint().port());
    }
    asio::ip::tcp::socket sock(*io);
    acceptor.accept(sock);
    return std::make_unique<TcpPeerStream>(std::move(io), std::move(sock));
}

bool punch_udp_hole(
    std::uint16_t local_udp_port,
    const std::string& peer_host,
    std::uint16_t peer_port,
    std::uint32_t timeout_ms) {
    asio::io_context io;
    asio::ip::udp::resolver resolver(io);
    const auto peer_ep = *resolver.resolve(asio::ip::udp::v4(), peer_host, std::to_string(peer_port)).begin();

    asio::ip::udp::socket sock(io, asio::ip::udp::endpoint(asio::ip::udp::v4(), local_udp_port));
    const std::string punch_msg = "SDPUNCH1";
    const std::string ack_msg = "SDPUNCH_ACK";

    bool punched = false;
    std::array<char, 64> buf{};
    asio::ip::udp::endpoint sender;

    asio::steady_timer send_timer(io);
    asio::steady_timer deadline(io);

    std::function<void()> do_recv = [&]() {
        sock.async_receive_from(
            asio::buffer(buf),
            sender,
            [&](const asio::error_code& ec, std::size_t n) {
                if (ec) {
                    return;
                }
                const std::string msg(buf.data(), n);
                if (msg == punch_msg || msg == ack_msg) {
                    if (msg == punch_msg) {
                        asio::error_code send_ec;
                        sock.send_to(asio::buffer(ack_msg), peer_ep, 0, send_ec);
                    }
                    punched = true;
                    send_timer.cancel();
                    deadline.cancel();
                    sock.close();
                    return;
                }
                do_recv();
            });
    };

    std::function<void()> do_send = [&]() {
        asio::error_code ec;
        sock.send_to(asio::buffer(punch_msg), peer_ep, 0, ec);
        send_timer.expires_after(std::chrono::milliseconds(50));
        send_timer.async_wait([&](const asio::error_code& tec) {
            if (!tec && !punched) {
                do_send();
            }
        });
    };

    deadline.expires_after(std::chrono::milliseconds(timeout_ms));
    deadline.async_wait([&](const asio::error_code& ec) {
        if (!ec) {
            send_timer.cancel();
            sock.close();
        }
    });

    do_recv();
    do_send();
    io.run();
    return punched;
}

} // namespace securedrop::transport
