#include "qwenwork.hpp"
#include <gtest/gtest.h>
#include <fstream>

using namespace agent;
TEST(QwenWork, DeniedBeforeDownload) {
  EXPECT_EQ(qwenwork::install([] { return false; },
                              [](auto &) {
                                ADD_FAILURE() << "unexpected launch";
                                return "failed";
                              }),
            "denied");
  EXPECT_EQ(qwenwork::arguments(true), L"/S /allusers");
  EXPECT_EQ(qwenwork::arguments(false), L"/S");
}
TEST(QwenWork, RejectsUntrustedFile) {
  auto path = std::filesystem::current_path() / "qwenwork-invalid-test.exe";
  std::ofstream(path, std::ios::binary) << "not a signed installation package";
  EXPECT_FALSE(qwenwork::trusted(path));
  std::filesystem::remove(path);
}
// Opt-in live check. Never starts the installer.
TEST(QwenWork, DISABLED_DownloadAndVerify) {
  std::filesystem::path downloaded;
  int checks = 0;
  auto status = qwenwork::install(
      [&] {
        ++checks;
        return true;
      },
      [&](auto &path) {
        downloaded = path;
        EXPECT_GT(std::filesystem::file_size(path), 0u);
        return "verified";
      });
  EXPECT_EQ(status, "verified");
  EXPECT_EQ(checks, 2);
  EXPECT_FALSE(std::filesystem::exists(downloaded));
}
