#pragma once
#include "agent.hpp"
#include <filesystem>
#include <iosfwd>
namespace agent::setup {
struct Address {
  string host;
  int port = 443;
};
Address parseAddress(const string &input);
std::vector<Config> configure(const std::filesystem::path &file);
std::vector<Config> readServers();
bool autoUpdate(const std::filesystem::path &file);
std::filesystem::path activeConfig();
bool startUpdater(const std::filesystem::path &file);
bool connected(const string &token);
std::shared_ptr<void> markConnected(const string &token);
std::filesystem::path defaultConfig();
bool startService(const std::filesystem::path &file);
void uninstallService(const std::filesystem::path &file);
int menu(const std::filesystem::path &file, std::istream &input, std::ostream &output);
void pairDevice(const string &code);
} // namespace agent::setup
