#pragma once
#include "json.hpp"
#include <string>

namespace panel {
void startMonitorThread();
Json overviewJson();
Json historyJson(int minutes);
Json netDetailJson();
Json processListJson();
Json killProcessJson(int pid, int sig);
} // namespace panel