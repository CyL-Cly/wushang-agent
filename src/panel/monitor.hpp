#pragma once
#include "json.hpp"
#include <string>
#include <vector>

namespace panel {
struct NetAddrCandidate {
  std::string iface;
  std::string ip;
  bool isIpv6 = false;
  bool isLoopback = false;
  bool isUp = true;
};

std::vector<std::string> filterAndSortLocalAddresses(const std::vector<NetAddrCandidate> &candidates);
void startMonitorThread();
Json overviewJson();
Json historyJson(int minutes);
Json netDetailJson();
Json processListJson();
Json killProcessJson(int pid, int sig);
} // namespace panel