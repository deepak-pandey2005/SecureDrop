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
