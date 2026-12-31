#pragma once
#include "agent.hpp"
#include <array>
#include <filesystem>
#include <future>
namespace agent::update {
struct Release {
  string version, sha;
  size_t size;
};
Release verify(const string &envelope, const string &platform);
bool matches(const Release &, const string &);
bool newer(const string &candidate, const string &current);
void setChinaNetwork(bool china);
std::array<string, 2> downloadUrls(const string &path, bool china);
Release latest(long timeout = 15);
string download(const Release &release, long timeout = 120);
void downloadToFile(const Release &release, const std::filesystem::path &dest, long timeout = 120);
string releaseUrl(const string &version);
int check(bool stage);
std::future<UpdateCheckResult> request(const string &id);
} // namespace agent::update
