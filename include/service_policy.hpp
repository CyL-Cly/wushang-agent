#pragma once
#include "agent.hpp"
#include <sys/stat.h>
#include <unistd.h>
namespace agent {
inline bool safeService(string name) {
  if (!config.management || !config.services.contains(name) || name.empty() || name[0] == '.' ||
      name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") !=
          string::npos)
    return false;
  if (name.ends_with(".service"))
    name.resize(name.size() - 8);
  for (auto &c : name)
    c = char(tolower((unsigned char)c));
  for (auto prefix :
       {"wushang",  "systemd",  "ssh",       "polkit",    "login",  "getty",     "network",  "dhcp",
        "firewall", "nftables", "iptables",  "apparmor",  "audit",  "ufw",       "selinux",  "dbus",
        "resolved", "dns",      "netifd",    "dropbear",  "rpcd",   "ubus",      "procd",    "uhttpd",
        "odhcp",    "sysctl",   "sysfs",     "syslog",    "boot",   "mount",     "fstab",    "watchdog",
        "fail2ban", "openvpn",  "wireguard", "tailscale", "chrony", "ntp",       "security", "avahi",
        "logd",     "uhttp",    "luci",      "oomd",      "udev",   "wpa",       "hostapd",  "wan",
        "lan",      "vpn",      "relayd",    "mwan",      "ppp",    "firewalld", "unbound"})
    if (name.starts_with(prefix))
      return false;
  return !name.empty();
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
  if (startup) {
    if (l["status"] == "enabled")
      r.add_allowed(DISABLE);
    else if (l["status"] == "disabled")
      r.add_allowed(ENABLE);
  } else if (l["status"] == "running") {
    r.add_allowed(STOP);
    r.add_allowed(RESTART);
  } else if (l["status"] == "stopped" || l["status"] == "failed")
    r.add_allowed(START);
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
    if (a == RESTART &&
        (v.metrics().find("pid") == v.metrics().end() || r.metrics().find("pid") == r.metrics().end() ||
         v.metrics().at("pid") == r.metrics().at("pid")))
      continue;
    return "ok";
  }
  return "unknown";
}
} // namespace agent