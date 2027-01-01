#pragma once
#include <libwebsockets.h>
#include <string_view>

namespace agent {
// The LWS route watcher is optional. Keep errors (even with identical text)
// and diagnostics from the agent's own network watcher visible.
inline bool ignoreLwsWarning(int level, std::string_view line) noexcept {
  if (level != LLL_WARN) return false;
  if (line.starts_with("[W] ")) line.remove_prefix(4);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
    line.remove_suffix(1);
  return line == "rops_pt_init_destroy_netlink: netlink bind failed";
}
} // namespace agent
