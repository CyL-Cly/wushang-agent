#pragma once
#include "json.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace panel {

inline constexpr int64_t kMonitorRetentionSec = 7 * 86400;

struct NetAddrCandidate {
  std::string iface;
  std::string ip;
  bool isIpv6 = false;
  bool isLoopback = false;
  bool isUp = true;
};

std::vector<std::string> filterAndSortLocalAddresses(const std::vector<NetAddrCandidate> &candidates);
void startMonitorThread();
void stopMonitorThread();
void flushMonitorBuffer();
int64_t pruneMonitorHistory(int64_t nowSec, int batchSize = 1000, int maxBatches = 64);
void updatePanelPresence(const std::string &tabId, bool visible);
void touchPanelTab(const std::string &tabId);
void notifyMonitorCadence();
bool monitorIsActiveCadence();
void invalidateSiteCountsCache();
Json overviewJson();
Json historyJson(int minutes, int maxPoints = 360);
Json netDetailJson();
Json processListJson();
Json processListQueryJson(const std::string &q, const std::string &sortKey, size_t limit, size_t *totalOut = nullptr);
Json killProcessJson(int pid, int sig);
} // namespace panel
