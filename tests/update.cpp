#include "update.hpp"
#include "setup.hpp"
#include <gtest/gtest.h>
#include <fstream>
#include <random>
using namespace agent;
using namespace agent::update;
TEST(Update, SignedManifestIsBoundToPlatformVersionAndContent) {
  using namespace std::string_literals;
  string envelope =
      "\x80\x36\xC4\x4A\xF7\x14\x59\xC1\xAA\xCD\x8A\xA0\x01\x46\x8D\x0A\xF6\x3C\xB3\x49\x9C\x46\x48\xEB\x71"
      "\x14\x77\x6E\x63\x07\x07\x4C\x34\x4B\x1A\xDE\x63\x23\x9F\xC4\xAB\x9F\x2F\xF8\x31\x96\x08\xA9\xFC\x45"
      "\xFF\x0C\x0F\xA0\xB8\x41\x00\x2D\x4D\x75\x0D\xC2\x70\x02"
      "wushang-v1 linux-amd64 0.0.0 3 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"s;
  auto r = verify(envelope, "linux-amd64");
  EXPECT_EQ(r.version, "0.0.0");
  EXPECT_TRUE(matches(r, "abc"));
  EXPECT_FALSE(matches(r, "abd"));
  EXPECT_FALSE(matches(r, "abcx"));
  EXPECT_THROW(verify(envelope, "windows-amd64"), std::runtime_error);
  envelope[83] ^= 1;
  EXPECT_THROW(verify(envelope, "linux-amd64"), std::runtime_error);
  EXPECT_THROW(verify("<html>", "linux-amd64"), std::runtime_error);
}
TEST(Update, StrictlyIncreasingVersionsOnly) {
  EXPECT_TRUE(newer("2.10.0", "2.9.9"));
  EXPECT_FALSE(newer("2.0.9", "2.1.0"));
  EXPECT_FALSE(newer(WUSHANG_VERSION, WUSHANG_VERSION));
  for (auto s : {"2.01.2", "3.1", "v4.0.0", "3.0.0-dev", "0.0.1/../", "99999999999.1.1"})
    EXPECT_THROW(newer(s, "2.1.0"), std::runtime_error);
}
TEST(Update, GlobalPolicyIsLocal) {
  namespace fs = std::filesystem;
  auto path =
      fs::temp_directory_path() / ("agent-update-" + std::to_string(std::random_device{}()) + ".toml");
  std::ofstream(path) << "auto_update=false\n[[servers]]\nauto_update=true\n";
  EXPECT_FALSE(setup::autoUpdate(path));
  std::ofstream(path) << "host='example.com'\n";
  EXPECT_TRUE(setup::autoUpdate(path));
  fs::remove(path);
}
TEST(Update, GitHubDownloadOrder) {
  for (string path : {"latest/download/wushang-agent-linux-amd64.manifest",
                      "download/openwrt-v2.2.15/wushang-agent-openwrt-25.12-arm64.bin"}) {
    const auto direct = "https://github.com/CyL-Cly/wushang-agent/releases/" + path;
    const auto proxy = "https://gh-proxy.com/" + direct;
    EXPECT_EQ(downloadUrls(path, true), (std::array{proxy, direct}));
    EXPECT_EQ(downloadUrls(path, false), (std::array{direct, proxy}));
  }
}
TEST(Update, ReleaseUrlValidatesVersion) {
  EXPECT_EQ(releaseUrl("2.2.5"),
            "https://github.com/CyL-Cly/wushang-agent/releases/tag/v2.2.5");
  EXPECT_TRUE(releaseUrl("2.2.6").ends_with("/tag/v2.2.6"));
#if defined(_WIN32)
  EXPECT_TRUE(releaseUrl("2.2.7").ends_with("/tag/windows-v2.2.7"));
#elif defined(OPENWRT)
  EXPECT_TRUE(releaseUrl("2.2.7").ends_with("/tag/openwrt-v2.2.7"));
#else
  EXPECT_TRUE(releaseUrl("2.2.7").ends_with("/tag/linux-v2.2.7"));
#endif
  for (auto s : {"2.01.2", "v2.2.5", "2.2", "2.2.5/../evil"})
    EXPECT_THROW(releaseUrl(s), std::runtime_error);
}
