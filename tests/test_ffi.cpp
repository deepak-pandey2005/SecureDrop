#include <doctest/doctest.h>

#include "securedrop/ffi.h"
#include "securedrop/server.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

TEST_CASE("C FFI STUN probe and E2EE offline drop roundtrip") {
    const auto tmp = std::filesystem::temp_directory_path() / "sd_test_ffi";
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);

    securedrop::server::ServerConfig cfg;
    cfg.tcp_port = 0;
    cfg.udp_stun_port = 0;
    cfg.db_path = tmp / "ffi.db";

    securedrop::server::SecureDropServer srv(cfg);
    srv.start();

    char err[256]{};
    char* stun_ep = sd_stun_probe("127.0.0.1", srv.udp_port(), err, sizeof(err));
    REQUIRE(stun_ep != nullptr);
    CHECK(std::string(stun_ep).starts_with("127.0.0.1:"));
    sd_free_string(stun_ep);

    const auto src = tmp / "hello.txt";
    const auto dst = tmp / "out.txt";
    {
        std::ofstream out(src);
        out << "flutter ffi test payload";
    }

    CHECK(sd_drop_upload(
              "127.0.0.1",
              srv.tcp_port(),
              "flutter_user",
              "flutter_pass",
              "ffi-drop-1",
              "135790",
              src.c_str(),
              300,
              1,
              err,
              sizeof(err)) == 0);

    CHECK(sd_drop_fetch(
              "127.0.0.1",
              srv.tcp_port(),
              "ffi-drop-1",
              "135790",
              dst.c_str(),
              err,
              sizeof(err)) == 0);

    {
        std::ifstream in(dst);
        std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CHECK(got == "flutter ffi test payload");
    }

    // Burned after first download
    CHECK(sd_drop_fetch(
              "127.0.0.1",
              srv.tcp_port(),
              "ffi-drop-1",
              "135790",
              dst.c_str(),
              err,
              sizeof(err)) != 0);

    // History add + query via FFI
    CHECK(sd_history_add(
              "127.0.0.1",
              srv.tcp_port(),
              "flutter_user",
              "flutter_pass",
              "hello.txt (24B)",
              "completed",
              err,
              sizeof(err)) == 0);

    char* hist_json = sd_history_query(
        "127.0.0.1",
        srv.tcp_port(),
        "flutter_user",
        "flutter_pass",
        err,
        sizeof(err));
    REQUIRE(hist_json != nullptr);
    CHECK(std::string(hist_json).find("hello.txt (24B)") != std::string::npos);
    sd_free_string(hist_json);

    srv.stop();
    std::filesystem::remove_all(tmp);
}
