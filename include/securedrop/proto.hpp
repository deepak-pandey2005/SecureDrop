#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace securedrop::proto {

inline constexpr std::uint16_t kProtocolVersion = 1;
inline constexpr std::size_t kDefaultChunkSize = 256 * 1024;
inline constexpr std::size_t kMaxFrameSize = 16 * 1024 * 1024;

using TransferId = std::array<std::uint8_t, 16>;
using Sha256Digest = std::array<std::uint8_t, 32>;
using Nonce24 = std::array<std::uint8_t, 24>;

enum class MessageType : std::uint8_t {
    Hello = 0x01,
    KeyExchange = 0x02,
    TransferOffer = 0x03,
    TransferAccept = 0x04,
    TransferReject = 0x05,
    EncryptedChunk = 0x06,
    ChunkAck = 0x07,
    TransferComplete = 0x08,
    Error = 0xFF,
};

struct ProtoError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct FileMeta {
    std::string name;
    std::uint64_t size = 0;
    std::uint32_t chunk_size = static_cast<std::uint32_t>(kDefaultChunkSize);
    Sha256Digest sha256{};

    bool operator==(const FileMeta&) const = default;
};

struct HelloMsg {
    TransferId device_id{};
    std::string device_name;
    std::uint16_t protocol_version = kProtocolVersion;

    bool operator==(const HelloMsg&) const = default;
};

struct KeyExchangeMsg {
    std::array<std::uint8_t, 32> public_key{};
    std::array<std::uint8_t, 32> pin_proof{};

    bool operator==(const KeyExchangeMsg&) const = default;
};

struct TransferOfferMsg {
    TransferId transfer_id{};
    FileMeta file;

    bool operator==(const TransferOfferMsg&) const = default;
};

struct TransferAcceptMsg {
    TransferId transfer_id{};
    std::uint64_t resume_chunk = 0;

    bool operator==(const TransferAcceptMsg&) const = default;
};

struct TransferRejectMsg {
    TransferId transfer_id{};
    std::string reason;

    bool operator==(const TransferRejectMsg&) const = default;
};

struct EncryptedChunkMsg {
    TransferId transfer_id{};
    std::uint64_t chunk_index = 0;
    Nonce24 nonce{};
    std::vector<std::uint8_t> ciphertext;

    bool operator==(const EncryptedChunkMsg&) const = default;
};

struct ChunkAckMsg {
    TransferId transfer_id{};
    std::uint64_t chunk_index = 0;

    bool operator==(const ChunkAckMsg&) const = default;
};

struct TransferCompleteMsg {
    TransferId transfer_id{};
    Sha256Digest sha256{};

    bool operator==(const TransferCompleteMsg&) const = default;
};

struct ErrorMsg {
    std::string message;

    bool operator==(const ErrorMsg&) const = default;
};

using Message = std::variant<
    HelloMsg,
    KeyExchangeMsg,
    TransferOfferMsg,
    TransferAcceptMsg,
    TransferRejectMsg,
    EncryptedChunkMsg,
    ChunkAckMsg,
    TransferCompleteMsg,
    ErrorMsg>;

/// Encode a Message into `[len: u32 BE][msg_type: u8][payload]`.
std::vector<std::uint8_t> encode_frame(const Message& msg);

/// Decode a Message from `[msg_type: u8][payload]` (after the 4-byte length prefix).
Message decode_body(std::span<const std::uint8_t> body);

/// Parse the 4-byte big-endian frame length prefix and validate against `kMaxFrameSize`.
std::size_t parse_frame_length(std::span<const std::uint8_t, 4> header);

} // namespace securedrop::proto
