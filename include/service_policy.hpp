#pragma once
#include "agent.hpp"
#include <sys/stat.h>
#include <unistd.h>
namespace agent {
inline bool safeService(string name) {
  if (!config.management || name.empty() || name[0] == '.' || name.find('/') != string::npos)
    return false;
  if (name.ends_with(".service"))
    name.resize(name.size() - 8);
  for (auto &c : name)
    c = char(tolower((unsigned char)c));
  // Match the actual unit (including template instances), not unrelated prefixes such as "lan" in "language".
  if (auto instance = name.find('@'); instance != string::npos)
    name.resize(instance);
  static const std::set<string> critical{
      "wushang-agent", "wushang-update", "wushang-panel", "wushang", "polkit", "login", "getty",
      "firewall", "firewalld", "nftables", "iptables", "apparmor", "audit", "auditd", "ufw", "selinux",
      "dbus", "dbus-broker", "netifd", "rpcd", "ubus", "ubusd", "procd", "sysctl", "sysfs", "syslog",
      "boot", "mount", "fstab", "watchdog", "fail2ban", "security", "logd", "oomd", "udev"};
  return !name.empty() && !name.starts_with("systemd-") && !critical.contains(name);
}
inline string identity(const string &path) {
  struct stat st{};
  if (lstat(path.c_str(), &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022))
    return {};
  return std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino) + ":" +
         std::to_string(st.st_ctim.tv_sec) + ":" + std::to_string(st.st_ctim.tv_nsec);
}
inline void grant(Row &r, bool startup, const string &path) {
  auto &l = labels(r);
  if (!safeService(l["service"]))
    return;
  string id = identity(path);
  if (id.empty())
    return;
  l["identity"] = id;
  grantServiceActions(r, startup);
}
inline bool unchanged(const Row &r, Action a) {
  auto rows = services(a == ENABLE || a == DISABLE);
  auto it = rows.find(r.key());
  if (it == rows.end())
    return false;
  auto &now = it->second;
  return std::ranges::find(now.allowed(), int(a)) != now.allowed().end() &&
         now.labels().at("identity") == r.labels().at("identity") &&
         now.labels().at("status") == r.labels().at("status") &&
         now.labels().at("service") == r.labels().at("service");
}
inline string readBack(const Row &r, Action a) {
  for (int i = 0; i < 12; i++) {
    std::this_thread::sleep_for(300ms);
    auto rows = services(a == ENABLE || a == DISABLE);
    if (!rows.contains(r.key()))
      return "unknown";
    const auto &v = rows.at(r.key());
    const auto &status = v.labels().at("status");
    if (status == "failed")
      return "failed";
    if (status != (a == ENABLE ? "enabled" : a == DISABLE ? "disabled" : a == STOP ? "stopped" : "running"))
      continue;
    if (a == RESTART && restartPidUnchanged(r, v))
      continue;
    return "ok";
  }
  return "unknown";
}
} // namespace agent
