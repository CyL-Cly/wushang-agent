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
void configure(const std::filesystem::path &file);
void pairDevice(const string &code);
int interactive(const std::filesystem::path &file, std::istream &input, std::ostream &output);
} // namespace agent::setup
