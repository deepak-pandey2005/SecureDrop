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
