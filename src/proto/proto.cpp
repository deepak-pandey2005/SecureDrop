#include "securedrop/proto.hpp"

#include <cstring>

namespace securedrop::proto {
namespace {

class BinaryWriter {
public:
    void write_u8(std::uint8_t v) { buf_.push_back(v); }

    void write_u16(std::uint16_t v) {
        buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }

    void write_u32(std::uint32_t v) {
        buf_.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }

    void write_u64(std::uint64_t v) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            buf_.push_back(static_cast<std::uint8_t>((v >> shift) & 0xFF));
        }
    }

    void write_bytes(std::span<const std::uint8_t> data) {
        buf_.insert(buf_.end(), data.begin(), data.end());
    }

    void write_vec(std::span<const std::uint8_t> data) {
        write_u32(static_cast<std::uint32_t>(data.size()));
        write_bytes(data);
    }

    void write_str(const std::string& s) {
        write_u32(static_cast<std::uint32_t>(s.size()));
        buf_.insert(buf_.end(), s.begin(), s.end());
    }

    std::vector<std::uint8_t> finish_frame() {
        const std::size_t body_len = buf_.size() - 4;
        if (body_len > kMaxFrameSize) {
            throw ProtoError("encoded frame exceeds kMaxFrameSize");
        }
        const auto len_be = static_cast<std::uint32_t>(body_len);
        buf_[0] = static_cast<std::uint8_t>((len_be >> 24) & 0xFF);
        buf_[1] = static_cast<std::uint8_t>((len_be >> 16) & 0xFF);
        buf_[2] = static_cast<std::uint8_t>((len_be >> 8) & 0xFF);
        buf_[3] = static_cast<std::uint8_t>(len_be & 0xFF);
        return std::move(buf_);
    }

    BinaryWriter() { buf_.resize(4, 0); }

private:
    std::vector<std::uint8_t> buf_;
};

class BinaryReader {
public:
    explicit BinaryReader(std::span<const std::uint8_t> data) : data_(data) {}

    std::uint8_t read_u8() {
        ensure(1);
        return data_[pos_++];
    }

    std::uint16_t read_u16() {
        ensure(2);
        const auto v = static_cast<std::uint16_t>((data_[pos_] << 8) | data_[pos_ + 1]);
        pos_ += 2;
        return v;
    }

    std::uint32_t read_u32() {
        ensure(4);
        const auto v = (static_cast<std::uint32_t>(data_[pos_]) << 24) |
                       (static_cast<std::uint32_t>(data_[pos_ + 1]) << 16) |
                       (static_cast<std::uint32_t>(data_[pos_ + 2]) << 8) |
                       static_cast<std::uint32_t>(data_[pos_ + 3]);
        pos_ += 4;
        return v;
    }

    std::uint64_t read_u64() {
        ensure(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) {
            v = (v << 8) | static_cast<std::uint64_t>(data_[pos_ + i]);
        }
        pos_ += 8;
        return v;
    }

    template <std::size_t N>
    std::array<std::uint8_t, N> read_array() {
        ensure(N);
        std::array<std::uint8_t, N> out{};
        std::memcpy(out.data(), data_.data() + pos_, N);
        pos_ += N;
        return out;
    }

    std::vector<std::uint8_t> read_vec() {
        const auto len = read_u32();
        ensure(len);
        std::vector<std::uint8_t> out(data_.begin() + pos_, data_.begin() + pos_ + len);
        pos_ += len;
        return out;
    }

    std::string read_str() {
        const auto len = read_u32();
        ensure(len);
        std::string out(reinterpret_cast<const char*>(data_.data() + pos_), len);
        pos_ += len;
        return out;
    }

    bool at_end() const noexcept { return pos_ == data_.size(); }

private:
    void ensure(std::size_t n) const {
        if (pos_ + n > data_.size()) {
            throw ProtoError("truncated protocol frame");
        }
    }

    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

template <class... Ts>
struct Overloaded : Ts... {
    using Ts::operator()...;
};

} // namespace

std::size_t parse_frame_length(std::span<const std::uint8_t, 4> header) {
    const std::size_t len = (static_cast<std::size_t>(header[0]) << 24) |
                            (static_cast<std::size_t>(header[1]) << 16) |
                            (static_cast<std::size_t>(header[2]) << 8) |
                            static_cast<std::size_t>(header[3]);
    if (len == 0) {
        throw ProtoError("empty protocol frame");
    }
    if (len > kMaxFrameSize) {
        throw ProtoError("frame size exceeds kMaxFrameSize");
    }
    return len;
}

std::vector<std::uint8_t> encode_frame(const Message& msg) {
    BinaryWriter w;
    std::visit(
        Overloaded{
            [&](const HelloMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::Hello));
                w.write_bytes(m.device_id);
                w.write_str(m.device_name);
                w.write_u16(m.protocol_version);
            },
            [&](const KeyExchangeMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::KeyExchange));
                w.write_bytes(m.public_key);
                w.write_bytes(m.pin_proof);
            },
            [&](const TransferOfferMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::TransferOffer));
                w.write_bytes(m.transfer_id);
                w.write_str(m.file.name);
                w.write_u64(m.file.size);
                w.write_u32(m.file.chunk_size);
                w.write_bytes(m.file.sha256);
            },
            [&](const TransferAcceptMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::TransferAccept));
                w.write_bytes(m.transfer_id);
                w.write_u64(m.resume_chunk);
            },
            [&](const TransferRejectMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::TransferReject));
                w.write_bytes(m.transfer_id);
                w.write_str(m.reason);
            },
            [&](const EncryptedChunkMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::EncryptedChunk));
                w.write_bytes(m.transfer_id);
                w.write_u64(m.chunk_index);
                w.write_bytes(m.nonce);
                w.write_vec(m.ciphertext);
            },
            [&](const ChunkAckMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::ChunkAck));
                w.write_bytes(m.transfer_id);
                w.write_u64(m.chunk_index);
            },
            [&](const TransferCompleteMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::TransferComplete));
                w.write_bytes(m.transfer_id);
                w.write_bytes(m.sha256);
            },
            [&](const RegisterAccountMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::RegisterAccount));
                w.write_str(m.username);
                w.write_str(m.password);
            },
            [&](const LoginAccountMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::LoginAccount));
                w.write_str(m.username);
                w.write_str(m.password);
            },
            [&](const AuthResultMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::AuthResult));
                w.write_u8(m.ok ? 1 : 0);
                w.write_str(m.session_token);
                w.write_str(m.message);
            },
            [&](const PeerRegisterMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::PeerRegister));
                w.write_str(m.session_token);
                w.write_bytes(m.device_id);
                w.write_str(m.device_name);
                w.write_u16(m.listen_port);
            },
            [&](const EndpointQueryMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::EndpointQuery));
                w.write_bytes(m.target_device_id);
            },
            [&](const EndpointResponseMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::EndpointResponse));
                w.write_bytes(m.target_device_id);
                w.write_u8(m.found ? 1 : 0);
                w.write_str(m.public_ip);
                w.write_u16(m.public_port);
            },
            [&](const RelayForwardMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::RelayForward));
                w.write_bytes(m.from_device_id);
                w.write_bytes(m.to_device_id);
                w.write_vec(m.opaque_payload);
            },
            [&](const OfflineDropUploadMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::OfflineDropUpload));
                w.write_str(m.session_token);
                w.write_str(m.drop_id);
                w.write_u32(m.ttl_seconds);
                w.write_u8(m.burn_after_download ? 1 : 0);
                w.write_vec(m.opaque_blob);
            },
            [&](const OfflineDropFetchMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::OfflineDropFetch));
                w.write_str(m.drop_id);
            },
            [&](const OfflineDropResultMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::OfflineDropResult));
                w.write_str(m.drop_id);
                w.write_u8(m.found ? 1 : 0);
                w.write_vec(m.opaque_blob);
            },
            [&](const HistoryAddMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::HistoryAdd));
                w.write_str(m.session_token);
                w.write_bytes(m.entry.transfer_id);
                w.write_vec(m.entry.encrypted_metadata);
                w.write_str(m.entry.status);
                w.write_u64(static_cast<std::uint64_t>(m.entry.created_at));
            },
            [&](const HistoryQueryMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::HistoryQuery));
                w.write_str(m.session_token);
            },
            [&](const HistoryResponseMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::HistoryResponse));
                w.write_u32(static_cast<std::uint32_t>(m.entries.size()));
                for (const auto& e : m.entries) {
                    w.write_bytes(e.transfer_id);
                    w.write_vec(e.encrypted_metadata);
                    w.write_str(e.status);
                    w.write_u64(static_cast<std::uint64_t>(e.created_at));
                }
            },
            [&](const ErrorMsg& m) {
                w.write_u8(static_cast<std::uint8_t>(MessageType::Error));
                w.write_str(m.message);
            },
        },
        msg);
    return w.finish_frame();
}

Message decode_body(std::span<const std::uint8_t> body) {
    if (body.empty()) {
        throw ProtoError("empty protocol frame body");
    }
    BinaryReader r(body);
    const auto tag = static_cast<MessageType>(r.read_u8());

    Message msg;
    switch (tag) {
    case MessageType::Hello: {
        HelloMsg m;
        m.device_id = r.read_array<16>();
        m.device_name = r.read_str();
        m.protocol_version = r.read_u16();
        msg = std::move(m);
        break;
    }
    case MessageType::KeyExchange: {
        KeyExchangeMsg m;
        m.public_key = r.read_array<32>();
        m.pin_proof = r.read_array<32>();
        msg = std::move(m);
        break;
    }
    case MessageType::TransferOffer: {
        TransferOfferMsg m;
        m.transfer_id = r.read_array<16>();
        m.file.name = r.read_str();
        m.file.size = r.read_u64();
        m.file.chunk_size = r.read_u32();
        m.file.sha256 = r.read_array<32>();
        msg = std::move(m);
        break;
    }
    case MessageType::TransferAccept: {
        TransferAcceptMsg m;
        m.transfer_id = r.read_array<16>();
        m.resume_chunk = r.read_u64();
        msg = std::move(m);
        break;
    }
    case MessageType::TransferReject: {
        TransferRejectMsg m;
        m.transfer_id = r.read_array<16>();
        m.reason = r.read_str();
        msg = std::move(m);
        break;
    }
    case MessageType::EncryptedChunk: {
        EncryptedChunkMsg m;
        m.transfer_id = r.read_array<16>();
        m.chunk_index = r.read_u64();
        m.nonce = r.read_array<24>();
        m.ciphertext = r.read_vec();
        msg = std::move(m);
        break;
    }
    case MessageType::ChunkAck: {
        ChunkAckMsg m;
        m.transfer_id = r.read_array<16>();
        m.chunk_index = r.read_u64();
        msg = std::move(m);
        break;
    }
    case MessageType::TransferComplete: {
        TransferCompleteMsg m;
        m.transfer_id = r.read_array<16>();
        m.sha256 = r.read_array<32>();
        msg = std::move(m);
        break;
    }
    case MessageType::RegisterAccount: {
        RegisterAccountMsg m;
        m.username = r.read_str();
        m.password = r.read_str();
        msg = std::move(m);
        break;
    }
    case MessageType::LoginAccount: {
        LoginAccountMsg m;
        m.username = r.read_str();
        m.password = r.read_str();
        msg = std::move(m);
        break;
    }
    case MessageType::AuthResult: {
        AuthResultMsg m;
        m.ok = r.read_u8() != 0;
        m.session_token = r.read_str();
        m.message = r.read_str();
        msg = std::move(m);
        break;
    }
    case MessageType::PeerRegister: {
        PeerRegisterMsg m;
        m.session_token = r.read_str();
        m.device_id = r.read_array<16>();
        m.device_name = r.read_str();
        m.listen_port = r.read_u16();
        msg = std::move(m);
        break;
    }
    case MessageType::EndpointQuery: {
        EndpointQueryMsg m;
        m.target_device_id = r.read_array<16>();
        msg = std::move(m);
        break;
    }
    case MessageType::EndpointResponse: {
        EndpointResponseMsg m;
        m.target_device_id = r.read_array<16>();
        m.found = r.read_u8() != 0;
        m.public_ip = r.read_str();
        m.public_port = r.read_u16();
        msg = std::move(m);
        break;
    }
    case MessageType::RelayForward: {
        RelayForwardMsg m;
        m.from_device_id = r.read_array<16>();
        m.to_device_id = r.read_array<16>();
        m.opaque_payload = r.read_vec();
        msg = std::move(m);
        break;
    }
    case MessageType::OfflineDropUpload: {
        OfflineDropUploadMsg m;
        m.session_token = r.read_str();
        m.drop_id = r.read_str();
        m.ttl_seconds = r.read_u32();
        m.burn_after_download = r.read_u8() != 0;
        m.opaque_blob = r.read_vec();
        msg = std::move(m);
        break;
    }
    case MessageType::OfflineDropFetch: {
        OfflineDropFetchMsg m;
        m.drop_id = r.read_str();
        msg = std::move(m);
        break;
    }
    case MessageType::OfflineDropResult: {
        OfflineDropResultMsg m;
        m.drop_id = r.read_str();
        m.found = r.read_u8() != 0;
        m.opaque_blob = r.read_vec();
        msg = std::move(m);
        break;
    }
    case MessageType::HistoryAdd: {
        HistoryAddMsg m;
        m.session_token = r.read_str();
        m.entry.transfer_id = r.read_array<16>();
        m.entry.encrypted_metadata = r.read_vec();
        m.entry.status = r.read_str();
        m.entry.created_at = static_cast<std::int64_t>(r.read_u64());
        msg = std::move(m);
        break;
    }
    case MessageType::HistoryQuery: {
        HistoryQueryMsg m;
        m.session_token = r.read_str();
        msg = std::move(m);
        break;
    }
    case MessageType::HistoryResponse: {
        HistoryResponseMsg m;
        const auto count = r.read_u32();
        m.entries.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            HistoryEntry e;
            e.transfer_id = r.read_array<16>();
            e.encrypted_metadata = r.read_vec();
            e.status = r.read_str();
            e.created_at = static_cast<std::int64_t>(r.read_u64());
            m.entries.push_back(std::move(e));
        }
        msg = std::move(m);
        break;
    }
    case MessageType::Error: {
        ErrorMsg m;
        m.message = r.read_str();
        msg = std::move(m);
        break;
    }
    default:
        throw ProtoError("unknown message type tag");
    }

    if (!r.at_end()) {
        throw ProtoError("trailing bytes in protocol frame");
    }
    return msg;
}

} // namespace securedrop::proto
