#pragma once
#include <string>
namespace agent::security {
inline constexpr unsigned protocol = 3;
inline constexpr char subprotocol[] = "wushang-v3";
#ifdef _WIN32
inline constexpr char platform[] = "windows";
#elif defined(OPENWRT)
inline constexpr char platform[] = "openwrt";
#else
inline constexpr char platform[] = "linux";
#endif
inline std::string releaseHeaderValue() {
  return std::to_string(protocol) + "/" + platform + "/" + WUSHANG_VERSION;
}
}
