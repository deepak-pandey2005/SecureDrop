#include <doctest/doctest.h>

#include "securedrop/crypto.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <random>
#include <thread>

using namespace securedrop;

namespace {

void run_e2e_transfer(transport::TransportKind kind) {
    const auto tmp = std::filesystem::temp_directory_path() /
                     ("sd_test_" + std::to_string(static_cast<int>(kind)));
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);

    const auto src_path = tmp / "payload.bin";
    const auto out_dir = tmp / "received";

    // 600 KiB random payload (spans 3 chunks of 256 KiB)
    std::vector<std::uint8_t> payload(600 * 1024 + 17);
    std::mt19937 rng(12345);
    for (auto& b : payload) {
        b = static_cast<std::uint8_t>(rng() & 0xFF);
    }
    {
        std::ofstream out(src_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    }

    std::atomic<std::uint16_t> bound_port{0};
    std::filesystem::path saved_path;

    std::thread recv_thread([&]() {
        auto stream = transport::listen_and_accept(0, kind, [&](std::uint16_t p) {
            bound_port.store(p);
            bound_port.notify_all();
        });
        saved_path = transfer::receive_file(
            *stream,
            crypto::random_id(),
            "receiver-test",
            "654321",
            out_dir);
    });

    bound_port.wait(0);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    auto sender_stream = transport::connect_peer("127.0.0.1", bound_port.load(), kind);
    transfer::send_file(
        *sender_stream,
        crypto::random_id(),
        "sender-test",
        "654321",
        src_path);

    recv_thread.join();

    std::ifstream in(saved_path, std::ios::binary);
    std::vector<std::uint8_t> received(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>());
    CHECK(received == payload);

    std::filesystem::remove_all(tmp);
}

} // namespace

TEST_CASE("end-to-end TCP encrypted file transfer") {
    run_e2e_transfer(transport::TransportKind::Tcp);
}

TEST_CASE("end-to-end QUIC encrypted file transfer") {
    run_e2e_transfer(transport::TransportKind::Quic);
}

TEST_CASE("resumable transfer resumes from existing .sdpart chunk") {
    const auto tmp = std::filesystem::temp_directory_path() / "sd_test_resume";
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);

    const auto src_path = tmp / "resume.bin";
    const auto out_dir = tmp / "out";
    std::filesystem::create_directories(out_dir);

    // 600 KiB payload (3 chunks: 256 KiB + 256 KiB + 88 KiB)
    std::vector<std::uint8_t> payload(600 * 1024);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 31) & 0xFF);
    }
    {
        std::ofstream out(src_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    }

    // Pre-populate .sdpart with chunk 0 + matching .sdpart.sha256
    crypto::Sha256Hasher h;
    h.update(payload);
    const auto expected_sha = h.finalize();

    const auto part_path = out_dir / "resume.bin.sdpart";
    const auto meta_path = out_dir / "resume.bin.sdpart.sha256";
    {
        std::ofstream pout(part_path, std::ios::binary);
        pout.write(reinterpret_cast<const char*>(payload.data()), proto::kDefaultChunkSize);
        std::ofstream mout(meta_path, std::ios::binary);
        mout.write(reinterpret_cast<const char*>(expected_sha.data()), static_cast<std::streamsize>(expected_sha.size()));
    }

    std::atomic<std::uint16_t> bound_port{0};
    std::filesystem::path saved_path;
    std::thread recv_t([&]() {
        auto s = transport::listen_and_accept(0, transport::TransportKind::Tcp, [&](std::uint16_t p) {
            bound_port.store(p);
            bound_port.notify_all();
        });
        saved_path = transfer::receive_file(*s, crypto::random_id(), "recv", "112233", out_dir);
    });

    bound_port.wait(0);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    auto sender_s = transport::connect_peer("127.0.0.1", bound_port.load(), transport::TransportKind::Tcp);
    std::uint64_t first_progress = 0;
    transfer::send_file(*sender_s, crypto::random_id(), "send", "112233", src_path, [&](const transfer::TransferProgress& p) {
        if (first_progress == 0) {
            first_progress = p.bytes_transferred;
        }
    });
    recv_t.join();

    // First progress update must be at chunk 1 (512 KiB), proving chunk 0 was skipped!
    CHECK(first_progress == 2 * proto::kDefaultChunkSize);
    CHECK_FALSE(std::filesystem::exists(part_path));
    CHECK_FALSE(std::filesystem::exists(meta_path));

    std::ifstream in(saved_path, std::ios::binary);
    std::vector<std::uint8_t> actual(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>());
    CHECK(actual == payload);

    std::filesystem::remove_all(tmp);
}
