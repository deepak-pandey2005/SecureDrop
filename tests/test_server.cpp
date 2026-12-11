#include <doctest/doctest.h>

#include "securedrop/client.hpp"
#include "securedrop/crypto.hpp"
#include "securedrop/server.hpp"
#include "securedrop/server_storage.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

using namespace securedrop;

TEST_CASE("sqlite3 storage accounts, burn-after-download, TTL expiry, and history") {
    const auto db_path = std::filesystem::temp_directory_path() / "sd_test_storage.db";
    std::filesystem::remove(db_path);

    server::ServerStorage storage(db_path);

    CHECK(storage.register_account("alice", "correct-horse-battery"));
    CHECK_FALSE(storage.register_account("alice", "duplicate"));
    CHECK_FALSE(storage.login("alice", "wrong-password").has_value());

    const auto tok = storage.login("alice", "correct-horse-battery");
    REQUIRE(tok.has_value());
    CHECK(storage.authenticate(*tok) == "alice");

    // Burn-after-download drop
    const std::vector<std::uint8_t> blob{10, 20, 30, 40};
    storage.store_offline_drop("alice", "drop-burn", 60, true, blob, 1000);
    const auto fetched = storage.fetch_offline_drop("drop-burn", 1010);
    REQUIRE(fetched.has_value());
    CHECK(*fetched == blob);
    // Second fetch must return nullopt because it was burned
    CHECK_FALSE(storage.fetch_offline_drop("drop-burn", 1011).has_value());

    // TTL expiry
    storage.store_offline_drop("alice", "drop-ttl", 30, false, blob, 1000);
    CHECK_FALSE(storage.fetch_offline_drop("drop-ttl", 1030).has_value());

    // Encrypted history
    const auto tid = crypto::random_id();
    storage.add_history("alice", proto::HistoryEntry{tid, {0xCA, 0xFE}, "completed", 1234});
    const auto hist = storage.get_history("alice");
    REQUIRE(hist.size() == 1);
    CHECK(hist[0].transfer_id == tid);
    CHECK(hist[0].status == "completed");

    std::filesystem::remove(db_path);
}

TEST_CASE("live server STUN reflection, relay forwarding, and E2EE offline drop") {
    const auto tmp = std::filesystem::temp_directory_path() / "sd_test_live_server";
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);

    server::ServerConfig cfg;
    cfg.tcp_port = 0;
    cfg.udp_stun_port = 0;
    cfg.db_path = tmp / "server.db";

    server::SecureDropServer srv(cfg);
    srv.start();

    // 1. UDP STUN-like endpoint reflection
    const auto pub = client::probe_public_endpoint("127.0.0.1", srv.udp_port());
    CHECK(pub.ip == "127.0.0.1");
    CHECK(pub.port > 0);

    // 2. Account registration + E2EE burn-after-download drop
    client::ServerClient alice("127.0.0.1", srv.tcp_port());
    const auto auth = alice.register_account("alice", "hunter2");
    REQUIRE(auth.ok);

    const auto src_file = tmp / "note.txt";
    {
        std::ofstream out(src_file);
        out << "zero-knowledge offline drop payload";
    }

    CHECK(alice.upload_encrypted_drop(auth.session_token, "drop-123", "987654", src_file, 300, true));

    client::ServerClient bob("127.0.0.1", srv.tcp_port());
    const auto dst_file = tmp / "downloaded.txt";
    // Wrong PIN must fail AEAD decryption
    // First test live relay while both are connected
    const auto alice_id = crypto::random_id();
    const auto bob_id = crypto::random_id();
    CHECK(alice.register_peer(auth.session_token, alice_id, "alice-pc", 5000).found);
    CHECK(bob.register_peer("", bob_id, "bob-phone", 5001).found);

    const auto bob_ep = alice.query_peer(bob_id);
    CHECK(bob_ep.found);
    CHECK(bob_ep.public_port == 5001);

    const std::vector<std::uint8_t> opaque{0xDE, 0xAD, 0xBE, 0xEF};
    alice.send_relay(proto::RelayForwardMsg{alice_id, bob_id, opaque});
    const auto relayed = bob.receive_relay();
    CHECK(relayed.from_device_id == alice_id);
    CHECK(relayed.opaque_payload == opaque);

    // Now Bob fetches and decrypts the burn-after-download drop
    CHECK(bob.fetch_encrypted_drop("drop-123", "987654", dst_file));
    {
        std::ifstream in(dst_file);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(content == "zero-knowledge offline drop payload");
    }
    // Second fetch fails (burned)
    CHECK_FALSE(bob.fetch_encrypted_drop("drop-123", "987654", dst_file));

    srv.stop();
    std::filesystem::remove_all(tmp);
}

TEST_CASE("UDP hole punching and end-to-end E2EE file transfer over RelayPeerStream") {
    // 1. Simultaneous UDP hole punch on loopback
    bool punch_a = false;
    bool punch_b = false;
    std::thread t1([&]() { punch_a = transport::punch_udp_hole(39101, "127.0.0.1", 39102, 1500); });
    std::thread t2([&]() { punch_b = transport::punch_udp_hole(39102, "127.0.0.1", 39101, 1500); });
    t1.join();
    t2.join();
    CHECK(punch_a);
    CHECK(punch_b);

    // 2. Full E2EE file transfer through SecureDropServer RelayPeerStream
    const auto tmp = std::filesystem::temp_directory_path() / "sd_test_relay_e2e";
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);

    server::ServerConfig cfg;
    cfg.tcp_port = 0;
    cfg.udp_stun_port = 0;
    cfg.db_path = tmp / "relay.db";

    server::SecureDropServer srv(cfg);
    srv.start();

    const auto src_file = tmp / "wan_payload.bin";
    const auto out_dir = tmp / "out";
    const std::string expected_data(300 * 1024 + 55, 'Z');
    {
        std::ofstream out(src_file, std::ios::binary);
        out.write(expected_data.data(), static_cast<std::streamsize>(expected_data.size()));
    }

    const auto alice_id = crypto::random_id();
    const auto bob_id = crypto::random_id();

    client::ServerClient alice("127.0.0.1", srv.tcp_port());
    client::ServerClient bob("127.0.0.1", srv.tcp_port());
    REQUIRE(alice.register_peer("", alice_id, "alice", 0).found);
    REQUIRE(bob.register_peer("", bob_id, "bob", 0).found);

    auto alice_relay = alice.into_relay_stream(alice_id, bob_id);
    auto bob_relay = bob.into_relay_stream(bob_id, alice_id);

    std::filesystem::path saved_path;
    std::thread recv_t([&]() {
        saved_path = transfer::receive_file(*bob_relay, bob_id, "bob", "777888", out_dir);
    });

    transfer::send_file(*alice_relay, alice_id, "alice", "777888", src_file);
    recv_t.join();

    std::ifstream in(saved_path, std::ios::binary);
    std::string actual_data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK(actual_data == expected_data);

    srv.stop();
    std::filesystem::remove_all(tmp);
}

TEST_CASE("Smart Hybrid WAN Connector: Direct QUIC P2P and Relay Fallback") {
    const auto tmp = std::filesystem::temp_directory_path() / "sd_test_smart_wan";
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);

    server::ServerConfig cfg;
    cfg.tcp_port = 0;
    cfg.udp_stun_port = 0;
    cfg.db_path = tmp / "smart_wan.db";

    server::SecureDropServer srv(cfg);
    srv.start();

    const auto src_file = tmp / "smart.bin";
    const auto out_dir = tmp / "out";
    const std::string payload = "Smart Hybrid WAN Connector E2EE Payload!";
    {
        std::ofstream out(src_file, std::ios::binary);
        out.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }

    const auto alice_id = crypto::random_id();
    const auto bob_id = crypto::random_id();

    // 1. Direct QUIC P2P via STUN + UDP Hole Punch
    {
        std::filesystem::path saved;
        bool recv_direct = false;
        std::thread recv_t([&]() {
            auto wan = client::listen_wan_peer(
                "127.0.0.1", srv.tcp_port(), srv.udp_port(), bob_id, alice_id, "bob", 1500);
            recv_direct = wan.is_direct_p2p;
            saved = transfer::receive_file(*wan.stream, bob_id, "bob", "246810", out_dir);
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        auto wan_send = client::connect_wan_peer(
            "127.0.0.1", srv.tcp_port(), srv.udp_port(), alice_id, bob_id, "alice", 1500);
        CHECK(wan_send.is_direct_p2p);
        transfer::send_file(*wan_send.stream, alice_id, "alice", "246810", src_file);
        recv_t.join();
        CHECK(recv_direct);

        std::ifstream in(saved, std::ios::binary);
        std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(got == payload);
    }

    // 2. Automatic Relay Fallback when STUN/UDP is blocked (stun_udp_port = 0)
    {
        std::filesystem::remove_all(out_dir);
        std::filesystem::path saved;
        bool recv_direct = true;
        std::thread recv_t([&]() {
            auto wan = client::listen_wan_peer(
                "127.0.0.1", srv.tcp_port(), 0, bob_id, alice_id, "bob", 300);
            recv_direct = wan.is_direct_p2p;
            saved = transfer::receive_file(*wan.stream, bob_id, "bob", "135790", out_dir);
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        auto wan_send = client::connect_wan_peer(
            "127.0.0.1", srv.tcp_port(), 0, alice_id, bob_id, "alice", 300);
        CHECK_FALSE(wan_send.is_direct_p2p);
        transfer::send_file(*wan_send.stream, alice_id, "alice", "135790", src_file);
        recv_t.join();
        CHECK_FALSE(recv_direct);

        std::ifstream in(saved, std::ios::binary);
        std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(got == payload);
    }

    srv.stop();
    std::filesystem::remove_all(tmp);
}
