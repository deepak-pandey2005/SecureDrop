#include <doctest/doctest.h>

#include "securedrop/proto.hpp"

#include <algorithm>

using namespace securedrop::proto;

TEST_CASE("roundtrip all message variants") {
    const TransferId tid{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const std::vector<Message> samples{
        HelloMsg{tid, "arch-laptop", kProtocolVersion},
        KeyExchangeMsg{{0x11}, {0x22}},
        TransferOfferMsg{tid, FileMeta{"secret.bin", 1024, 256, {0xAA}}},
        TransferAcceptMsg{tid, 3},
        TransferRejectMsg{tid, "declined"},
        EncryptedChunkMsg{tid, 7, {0x33}, {0xDE, 0xAD, 0xBE, 0xEF}},
        ChunkAckMsg{tid, 7},
        TransferCompleteMsg{tid, {0xBB}},
        RegisterAccountMsg{"alice", "s3cr3t"},
        LoginAccountMsg{"alice", "s3cr3t"},
        AuthResultMsg{true, "tok-123", "ok"},
        PeerRegisterMsg{"tok-123", tid, "phone", 9001},
        EndpointQueryMsg{tid},
        EndpointResponseMsg{tid, true, "203.0.113.10", 45123},
        RelayForwardMsg{tid, tid, {1, 2, 3}},
        OfflineDropUploadMsg{"tok-123", "drop-abc", 600, true, {9, 8, 7}},
        OfflineDropFetchMsg{"drop-abc"},
        OfflineDropResultMsg{"drop-abc", true, {9, 8, 7}},
        HistoryAddMsg{"tok-123", HistoryEntry{tid, {4, 5}, "completed", 1700000000}},
        HistoryQueryMsg{"tok-123"},
        HistoryResponseMsg{{HistoryEntry{tid, {4, 5}, "completed", 1700000000}}},
        ErrorMsg{"bad pin"},
    };

    for (const auto& expected : samples) {
        const auto frame = encode_frame(expected);
        std::array<std::uint8_t, 4> hdr{};
        std::copy_n(frame.begin(), 4, hdr.begin());
        const auto len = parse_frame_length(hdr);
        REQUIRE(len == frame.size() - 4);
        const auto actual = decode_body(std::span<const std::uint8_t>(frame.data() + 4, len));
        CHECK(actual == expected);
    }
}

TEST_CASE("rejects oversized frame length") {
    const std::array<std::uint8_t, 4> hdr{0x7F, 0xFF, 0xFF, 0xFF};
    CHECK_THROWS_AS(parse_frame_length(hdr), ProtoError);
}
