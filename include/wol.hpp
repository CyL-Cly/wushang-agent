#pragma once
#include <array>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace agent::openwrt {
using Mac = std::array<unsigned char, 6>;
using IPv4 = std::array<unsigned char, 4>;
using MagicPacket = std::array<unsigned char, 102>;
std::optional<Mac> wakeMac(const std::string &mac);
MagicPacket magicPacket(const Mac &mac);
bool matchesArp(const unsigned char *reply, size_t size, const Mac &mac, const IPv4 &ip, const Mac &local,
                const IPv4 &source);
#ifdef OPENWRT
std::string mainLanDevice();
std::string latestIPv4(const std::string &mac);

struct WakeJob {
  std::string id;
  std::mutex lock;
  std::deque<std::string> results;
  std::jthread worker;
  void report(std::string status);
  std::string take();
};
std::unique_ptr<WakeJob> wake(const std::string &id, const std::string &key, const std::string &ip);
#endif
} // namespace agent::openwrt
