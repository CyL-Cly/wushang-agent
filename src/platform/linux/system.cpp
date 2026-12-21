#include "agent.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <memory>
#include <pwd.h>
#include <ifaddrs.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <unordered_map>
namespace agent {
using namespace std;
namespace {
ssize_t readSmallBuf(const char *path, char *buf, size_t cap) {
  if (cap < 2) return -1;
  int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t total = 0;
  while (total + 1 < cap) {
    ssize_t n = ::read(fd, buf + total, cap - 1 - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return -1;
    }
    if (n == 0) break;
    total += size_t(n);
  }
  ::close(fd);
  buf[total] = '\0';
  return ssize_t(total);
}
string line(const string &path) {
  char buf[512];
  ssize_t n = readSmallBuf(path.c_str(), buf, sizeof buf);
  if (n <= 0) return {};
  char *nl = static_cast<char *>(memchr(buf, '\n', size_t(n)));
  return nl ? string(buf, size_t(nl - buf)) : string(buf, size_t(n));
}
string linkTarget(const string &path) {
  char b[4096];
  auto n = readlink(path.c_str(), b, sizeof b);
  return n > 0 && size_t(n) < sizeof b ? string(b, n) : string{};
}
const char *rfindChar(const char *s, size_t n, char ch) {
  while (n > 0) {
    --n;
    if (s[n] == ch) return s + n;
  }
  return nullptr;
}
bool numericCstr(const char *s) {
  if (!s || !*s) return false;
  for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p)
    if (*p < '0' || *p > '9') return false;
  return true;
}
int countEntriesFast(const char *path) {
  DIR *dir = opendir(path);
  if (!dir) return -1;
  int count = 0;
  while (auto *d = readdir(dir)) {
    if (d->d_name[0] != '.') ++count;
  }
  closedir(dir);
  return count;
}
// Skip disappearing processes and inaccessible descriptors rather than aborting a sample.
template <typename F> bool each(const string &path, F visit) {
  auto closeDir = [](DIR *p) { closedir(p); };
  unique_ptr<DIR, decltype(closeDir)> dir(opendir(path.c_str()), closeDir);
  if (!dir)
    return false;
  while (auto *d = readdir(dir.get()))
    if (d->d_name[0] != '.')
      visit(string(d->d_name));
  return true;
}
struct ProcId {
  uint64_t pid = 0;
  uint64_t born = 0;
  bool operator==(const ProcId &o) const { return pid == o.pid && born == o.born; }
};
struct ProcIdHash {
  size_t operator()(const ProcId &k) const noexcept {
    return std::hash<uint64_t>{}(k.pid) ^ (std::hash<uint64_t>{}(k.born) * 0x9e3779b97f4a7c15ULL + 0x9e3779b9ULL);
  }
};
struct ProcStaticCache {
  string exe;
  string user;
  uid_t uid = uid_t(-1);
};
string lookupUserCached(uid_t uid) {
  static thread_local unordered_map<uid_t, string> cache;
  static thread_local time_t passwdMtime = 0;
  static thread_local Clock::time_point lastCheck{};
  auto now = Clock::now();
  if (now - lastCheck > 300s || cache.empty()) {
    lastCheck = now;
    struct stat pst{};
    if (::stat("/etc/passwd", &pst) == 0 && pst.st_mtime != passwdMtime) {
      passwdMtime = pst.st_mtime;
      cache.clear();
    } else if (cache.size() > 1024) {
      cache.clear();
    }
  }
  auto it = cache.find(uid);
  if (it != cache.end()) return it->second;
  passwd record{}, *pw = nullptr;
  char buf[4096];
  string name;
  if (getpwuid_r(uid, &record, buf, sizeof buf, &pw) == 0 && pw && pw->pw_name)
    name = pw->pw_name;
  else
    name = to_string(uid);
  if (cache.size() < 1024) cache.emplace(uid, name);
  return name;
}
bool readProcIo(const char *pidStr, uint64_t &readBytes, bool &hasRead, uint64_t &writeBytes, bool &hasWrite) {
  hasRead = hasWrite = false;
  readBytes = writeBytes = 0;
  char path[64];
  snprintf(path, sizeof path, "/proc/%s/io", pidStr);
  char buf[1024];
  ssize_t n = readSmallBuf(path, buf, sizeof buf);
  if (n <= 0) return false;
  const char *p = buf;
  const char *end = buf + n;
  while (p < end) {
    const char *nl = static_cast<const char *>(memchr(p, '\n', size_t(end - p)));
    const char *lineEnd = nl ? nl : end;
    size_t len = size_t(lineEnd - p);
    if (len > 11 && memcmp(p, "read_bytes:", 11) == 0) {
      readBytes = strtoull(p + 11, nullptr, 10);
      hasRead = true;
    } else if (len > 12 && memcmp(p, "write_bytes:", 12) == 0) {
      writeBytes = strtoull(p + 12, nullptr, 10);
      hasWrite = true;
    }
    if (hasRead && hasWrite) break;
    p = nl ? nl + 1 : end;
  }
  return true;
}
bool numeric(const string &s) { return !s.empty() && s.find_first_not_of("0123456789") == string::npos; }
uint64_t num(const string &s, int base = 10) { return strtoull(s.c_str(), nullptr, base); }
vector<string> split(const string &s) {
  istringstream in(s);
  vector<string> out;
  for (string x; in >> x;)
    out.push_back(x);
  return out;
}
map<string, uint64_t> counters(const string &path) {
  ifstream in(path);
  map<string, uint64_t> out;
  for (string s; getline(in, s);) {
    auto i = s.find(':');
    if (i != string::npos)
      out[s.substr(0, i)] = num(s.substr(i + 1));
  }
  return out;
}
struct Rate {
  map<string, uint64_t> prev, next;
  Clock::time_point last{};
  double elapsed{};
  void begin() {
    auto now = Clock::now();
    elapsed = chrono::duration<double>(now - last).count();
    last = now;
    prev = std::move(next);
    next.clear();
  }
  bool rate(Row &r, const string &k, uint64_t value, double scale = 1) {
    auto key = r.key() + "/" + k;
    next[key] = value;
    auto p = prev.find(key);
    if (p == prev.end() || value < p->second || elapsed <= 0)
      return false;
    metrics(r)[k] = (value - p->second) * scale / elapsed;
    return true;
  }
};
void cpuInfo(Sample &a) {
  static thread_local map<string, std::pair<uint64_t, uint64_t>> last;
  auto &h = a.host;
  auto &s = a.state;
  static string model = []() {
    ifstream in("/proc/cpuinfo");
    for (string l; getline(in, l);)
      if (l.starts_with("model name") || l.starts_with("Hardware"))
        return l.substr(l.find(':') + 2);
    return string("CPU");
  }();
  h.add_cpu(model);
  auto &row = add(a.performance, "cpu", model);
  metrics(row)["cores"] = thread::hardware_concurrency();
  string freq = line("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq");
  if (numeric(freq))
    metrics(row)["mhz"] = num(freq) / 1000.;
  auto base = line("/sys/devices/system/cpu/cpu0/cpufreq/base_frequency");
  if (numeric(base))
    metrics(row)["base_mhz"] = num(base) / 1000.;
  static thread_local uint64_t lastKernel = 0;
  ifstream stat("/proc/stat");
  for (string l; getline(stat, l);) {
    auto v = split(l);
    if (v.empty())
      continue;
    if (v[0] == "btime" && v.size() > 1)
      h.set_boot_time(num(v[1]));
    if (!v[0].starts_with("cpu") || v.size() < 6)
      continue;
    uint64_t total = 0;
    for (size_t i = 1; i < min(v.size(), size_t(9)); ++i)
      total += num(v[i]);
    auto idle = num(v[4]) + num(v[5]);
    auto [t, f] = last[v[0]];
    last[v[0]] = {total, idle};
    if (v[0] == "cpu") {
      auto kernel = num(v[3]) + (v.size() > 7 ? num(v[6]) + num(v[7]) : 0);
      if (t && total > t && kernel >= lastKernel)
        metrics(row)["kernel"] = 100. * (kernel - lastKernel) / (total - t);
      lastKernel = kernel;
    }
    if (!t || total <= t || idle < f)
      continue;
    double value = clamp(100. - 100. * (idle - f) / (total - t), 0., 100.);
    if (v[0] == "cpu") {
      s.set_cpu(value);
      metrics(row)["cpu"] = value;
    } else
      metrics(row)["core " + v[0].substr(3)] = value;
  }
}
void devices(Sample &a, bool details) {
  auto &s = a.state;
  auto &h = a.host;
  static thread_local Rate d;
  d.begin();
  each("/sys/class/net", [&](const string &name) {
    if (name == "lo")
      return;
    string base = "/sys/class/net/" + name + "/";
    auto in = line(base + "statistics/rx_bytes"), out = line(base + "statistics/tx_bytes");
    if (in.empty() || out.empty())
      return;
    auto &r = add(a.performance, "net:" + name, name);
    auto &m = metrics(r);
    m["in"] = num(in);
    m["out"] = num(out);
    labels(r)["status"] = line(base + "operstate");
    bool physical = access((base + "device").c_str(), F_OK) == 0;
    bool bridge = access((base + "bridge").c_str(), F_OK) == 0;
    labels(r)["kind"] = bridge ? "bridge" : physical ? "physical" : "virtual";
    if (details) {
      m["mtu"] = num(line(base + "mtu"));
      auto speed = line(base + "speed");
      if (numeric(speed))
        m["speed"] = num(speed) * 1e6;
      labels(r)["MAC"] = line(base + "address");
      for (string field : {"packets", "errors", "dropped"}) {
        auto rx = line(base + "statistics/rx_" + field), tx = line(base + "statistics/tx_" + field);
        if (numeric(rx) && numeric(tx))
          m[field] = num(rx) + num(tx);
      }
    }
    bool use = config.interfaces.empty() ? physical : config.interfaces.contains(name);
#ifdef OPENWRT
    // DSA user ports can expose a device symlink as well as their lower MAC.
    // Keep them in the device view, but count the lower link only by default.
    if (use && config.interfaces.empty()) {
      auto index = line(base + "ifindex"), link = line(base + "iflink");
      if (numeric(index) && numeric(link) && index != link)
        use = false;
    }
    labels(r)["counted"] = use ? "yes" : "no";
    if (name.starts_with("wan") || name.starts_with("pppoe-wan"))
      labels(r)["role"] = "WAN";
    if (name.starts_with("lan") || name.starts_with("br-lan"))
      labels(r)["role"] = "LAN";
#endif
    bool rx = d.rate(r, "rx", num(in)), tx = d.rate(r, "tx", num(out));
    if (use) {
      s.set_net_in_transfer(s.net_in_transfer() + num(in));
      s.set_net_out_transfer(s.net_out_transfer() + num(out));
      if (rx)
        s.set_net_in_speed(s.net_in_speed() + m["rx"]);
      if (tx)
        s.set_net_out_speed(s.net_out_speed() + m["tx"]);
    }
  });
  set<dev_t> seen;
  ifstream mounts("/proc/self/mounts");
#ifdef OPENWRT
  // The overlay root and its writable backing mount have distinct st_dev.
  bool overlayRoot = false;
  if (config.disks.empty()) {
    for (string l; getline(mounts, l);) {
      auto v = split(l);
      if (v.size() >= 4 && v[1] == "/" && v[2] == "overlay" &&
          (v[0] == "overlayfs:/overlay" || v[3].find("upperdir=/overlay/") != string::npos)) {
        overlayRoot = true;
        break;
      }
    }
    mounts.clear();
    mounts.seekg(0);
  }
#endif
  for (string l; getline(mounts, l);) {
    auto v = split(l);
    if (v.size() < 3)
      continue;
    auto path = v[1];
    if (!config.disks.empty() ? !config.disks.contains(path) : (!v[0].starts_with("/dev/") && path != "/"))
      continue;
    struct stat st{};
    struct statvfs fs{};
    if (stat(path.c_str(), &st) || seen.contains(st.st_dev) || statvfs(path.c_str(), &fs) || !fs.f_blocks)
      continue;
    seen.insert(st.st_dev);
    auto size = uint64_t(fs.f_blocks) * fs.f_frsize, used = uint64_t(fs.f_blocks - fs.f_bfree) * fs.f_frsize;
    auto &r = add(a.performance, "volume:" + path, path);
#ifdef OPENWRT
    bool counted = !overlayRoot || (path != "/overlay" && path != "/rom");
    labels(r)["counted"] = counted ? "yes" : "no";
    if (counted)
#endif
    {
      h.set_disk_total(h.disk_total() + size);
      s.set_disk_used(s.disk_used() + used);
    }
    metrics(r)["total"] = size;
    metrics(r)["used"] = used;
    labels(r)["filesystem"] = v[2];
  }
  if (details) {
    ifaddrs *list = nullptr;
    if (getifaddrs(&list) == 0) {
      for (auto *it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr)
          continue;
        auto k = string("net:") + it->ifa_name;
        if (!a.performance.contains(k))
          continue;
        int family = it->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6)
          continue;
        char buf[INET6_ADDRSTRLEN]{};
        const void *raw = family == AF_INET
                              ? (void *)&reinterpret_cast<sockaddr_in *>(it->ifa_addr)->sin_addr
                              : (void *)&reinterpret_cast<sockaddr_in6 *>(it->ifa_addr)->sin6_addr;
        if (!inet_ntop(family, raw, buf, sizeof buf))
          continue;
        auto &str = labels(a.performance.at(k))[family == AF_INET ? "IPv4" : "IPv6"];
        if (!str.empty())
          str += ", ";
        str += buf;
      }
      freeifaddrs(list);
    }
  }
  {
    ifstream disks("/proc/diskstats");
    for (string l; getline(disks, l);) {
      auto v = split(l);
      if (v.size() < 14 || v[2].starts_with("loop") || v[2].starts_with("ram") ||
          access(("/sys/block/" + v[2]).c_str(), F_OK))
        continue;
      auto &r = add(a.performance, "disk:" + v[2], v[2]);
      if (details) {
        string path = "/sys/block/" + v[2] + "/";
        auto model = line(path + "device/model"), rotational = line(path + "queue/rotational");
        if (!model.empty())
          labels(r)["model"] = model;
        if (numeric(rotational))
          labels(r)["kind"] = v[2].starts_with("nvme") ? "NVMe" : rotational == "1" ? "HDD" : "SSD";
      }
      d.rate(r, "read", num(v[5]), 512);
      d.rate(r, "write", num(v[9]), 512);
      d.rate(r, "busy", num(v[12]), .1);
      d.rate(r, "iops", num(v[3]) + num(v[7]));
    }
  }
}
void sensors(Sample &a) {
  // Package, core and GPU junction temperatures are often exposed only via hwmon.
  each("/sys/class/hwmon", [&](string device) {
    if (!device.starts_with("hwmon"))
      return;
    string dir = "/sys/class/hwmon/" + device + "/", chip = line(dir + "name");
    each(dir, [&](string file) {
      if (!file.starts_with("temp") || !file.ends_with("_input") || a.state.temperatures_size() >= 128)
        return;
      auto raw = line(dir + file);
      if (!signedDigits(raw))
        return;
      double value = strtoll(raw.c_str(), nullptr, 10) / 1000.;
      if (value <= 0 || value > 160)
        return;
      auto label = line(dir + file.substr(0, file.size() - 6) + "_label");
      auto *sensor = a.state.add_temperatures();
      sensor->set_name(chip + " " + (label.empty() ? file : label));
      sensor->set_temperature(value);
      metrics(add(a.performance, "sensor:" + device + ":" + file, sensor->name()))["temperature"] = value;
    });
  });
  each("/sys/class/thermal", [&](string n) {
    if (!n.starts_with("thermal_zone"))
      return;
    string path = "/sys/class/thermal/" + n + "/", val = line(path + "temp");
    if (!signedDigits(val))
      return;
    auto temperature = strtoll(val.c_str(), nullptr, 10);
    if (temperature < -273150 || temperature > 160000)
      return;
    auto *t = a.state.add_temperatures();
    t->set_name(line(path + "type"));
    t->set_temperature(temperature / 1000.);
    metrics(add(a.performance, "sensor:" + n, t->name()))["temperature"] = t->temperature();
  });
#ifndef OPENWRT
  each("/sys/class/power_supply", [&](string n) {
    string p = "/sys/class/power_supply/" + n + "/", level = line(p + "capacity");
    if (line(p + "type") != "Battery" || !numeric(level))
      return;
    auto &r = add(a.performance, "battery:" + n, n);
    metrics(r)["battery"] = num(level);
    labels(r)["status"] = line(p + "status");
    auto now = line(p + "energy_full"), design = line(p + "energy_full_design"),
         power = line(p + "power_now");
    if (numeric(now) && numeric(design) && num(design))
      metrics(r)["health"] = 100. * num(now) / num(design);
    if (numeric(power))
      metrics(r)["power"] = num(power) / 1e6;
  });
  each("/sys/class/drm", [&](string n) {
    if (!n.starts_with("card") || !numeric(n.substr(4)))
      return;
    string p = "/sys/class/drm/" + n + "/device/", val = line(p + "gpu_busy_percent");
    if (!numeric(val))
      return;
    a.host.add_gpu(n);
    a.state.add_gpu(num(val));
    auto *gpu = a.state.add_gpus();
    gpu->set_utilization(num(val));
    auto total = line(p + "mem_info_vram_total"), used = line(p + "mem_info_vram_used");
    if (numeric(total) && numeric(used)) {
      gpu->set_memory_total(num(total) >> 20);
      gpu->set_memory_used(num(used) >> 20);
    }
    auto &r = add(a.performance, "gpu:" + n, n);
    metrics(r)["gpu"] = num(val);
    for (auto k : {"mem_info_vram_total", "mem_info_vram_used"}) {
      auto v = line(p + k);
      if (numeric(v))
        metrics(r)[k] = num(v);
    }
  });
#endif
}
struct Process {
  string name, key, path, status;
  uint64_t pidNum = 0, born = 0, ppid = 0, threads = 0, time = 0, rss = 0;
  uid_t uid = uid_t(-1);
};
Process inspectFast(const char *pidStr, uint64_t pidNum, bool needExe, const ProcStaticCache *cached = nullptr) {
  Process p;
  char pathBuf[64];
  snprintf(pathBuf, sizeof pathBuf, "/proc/%s/stat", pidStr);
  char statBuf[1024];
  ssize_t n = readSmallBuf(pathBuf, statBuf, sizeof statBuf);
  if (n <= 0) return {};
  const char *lp = static_cast<const char *>(memchr(statBuf, '(', size_t(n)));
  const char *rp = lp ? rfindChar(statBuf, size_t(n), ')') : nullptr;
  if (!lp || !rp || rp <= lp) return {};
  p.name.assign(lp + 1, size_t(rp - lp - 1));
  const char *cur = rp + 1;
  const char *end = statBuf + n;
  auto nextTok = [&](const char *&ts, const char *&te) -> bool {
    while (cur < end && (*cur == ' ' || *cur == '\t')) ++cur;
    if (cur >= end) return false;
    ts = cur;
    while (cur < end && *cur != ' ' && *cur != '\t' && *cur != '\n') ++cur;
    te = cur;
    return true;
  };
  const char *ts = nullptr, *te = nullptr;
  uint64_t utime = 0, stime = 0;
  int idx = 0;
  while (idx <= 21 && nextTok(ts, te)) {
    if (idx == 0) p.status.assign(ts, size_t(te - ts));
    else if (idx == 1) p.ppid = strtoull(ts, nullptr, 10);
    else if (idx == 11) utime = strtoull(ts, nullptr, 10);
    else if (idx == 12) stime = strtoull(ts, nullptr, 10);
    else if (idx == 17) p.threads = strtoull(ts, nullptr, 10);
    else if (idx == 19) {
      p.born = strtoull(ts, nullptr, 10);
      p.key.reserve(32);
      p.key.append(pidStr);
      p.key.push_back(':');
      p.key.append(ts, size_t(te - ts));
    } else if (idx == 21) {
      static const long pageSize = sysconf(_SC_PAGESIZE);
      p.rss = strtoull(ts, nullptr, 10) * uint64_t(pageSize > 0 ? pageSize : 4096);
    }
    ++idx;
  }
  if (idx < 22 || p.key.empty()) return {};
  p.pidNum = pidNum;
  p.time = utime + stime;
  if (cached && !cached->exe.empty() && !needExe) {
    p.path = cached->exe;
  } else {
    snprintf(pathBuf, sizeof pathBuf, "/proc/%s/exe", pidStr);
    char linkBuf[4096];
    ssize_t ln = ::readlink(pathBuf, linkBuf, sizeof linkBuf);
    if (ln > 0 && size_t(ln) < sizeof linkBuf) p.path.assign(linkBuf, size_t(ln));
  }
  if (cached && cached->uid != uid_t(-1)) {
    p.uid = cached->uid;
  } else {
    snprintf(pathBuf, sizeof pathBuf, "/proc/%s", pidStr);
    struct stat st{};
    if (!::stat(pathBuf, &st)) p.uid = st.st_uid;
  }
  return p;
}
Process inspect(const string &pid) {
  return inspectFast(pid.c_str(), num(pid), true, nullptr);
}
bool permitted(const Process &p, int pid) {
  return config.management && pid > 1 && pid != getpid() && p.born && p.status != "Z" &&
         p.path.starts_with('/') && !p.path.ends_with(" (deleted)") && !p.path.ends_with("/wushang-agent");
}
string ip(const string &endpoint, bool ipv6) {
  uint32_t raw[4]{};
  char out[INET6_ADDRSTRLEN]{};
  for (int i = 0; i < (ipv6 ? 4 : 1); i++)
    raw[i] = num(endpoint.substr(8 * i, 8), 16);
  return inet_ntop(ipv6 ? AF_INET6 : AF_INET, raw, out, sizeof out) ? out : "";
}
} // namespace
Sample systemSample(bool details) {
  Sample a;
  auto &h = a.host;
  auto &s = a.state;
  utsname os{};
  uname(&os);
  h.set_arch(os.machine);
  h.set_hostname(os.nodename);
  h.set_platform_version(os.release);
  h.set_version(WUSHANG_VERSION);
#ifdef OPENWRT
  h.set_platform("openwrt");
#else
  h.set_platform("linux");
#endif
  cpuInfo(a);
  s.set_uptime(num(line("/proc/uptime")));
  auto load = split(line("/proc/loadavg"));
  if (load.size() >= 3) {
    s.set_load1(atof(load[0].c_str()));
    s.set_load5(atof(load[1].c_str()));
    s.set_load15(atof(load[2].c_str()));
  }
  auto m = counters("/proc/meminfo");
  h.set_mem_total(m["MemTotal"] * 1024);
  h.set_swap_total(m["SwapTotal"] * 1024);
  s.set_mem_used(h.mem_total() - 1024 * (m.contains("MemAvailable") ? m["MemAvailable"] : m["MemFree"]));
  s.set_swap_used(h.swap_total() - 1024 * m["SwapFree"]);
  auto &ram = metrics(add(a.performance, "memory", "Memory"));
  ram["total"] = h.mem_total();
  ram["memory"] = s.mem_used();
  ram["available"] = h.mem_total() - s.mem_used();
  ram["cached"] = m["Cached"] * 1024;
  ram["swap"] = s.swap_used();
  if (DIR *pd = opendir("/proc")) {
    uint64_t pcount = 0;
    while (auto *ent = readdir(pd))
      if (ent->d_name[0] >= '1' && ent->d_name[0] <= '9' && numericCstr(ent->d_name)) ++pcount;
    closedir(pd);
    s.set_process_count(pcount);
  }
  for (auto file : {"/proc/net/sockstat", "/proc/net/sockstat6"}) {
    ifstream in(file);
    for (string l; getline(in, l);) {
      auto v = split(l);
      if (v.size() < 3 || v[1] != "inuse")
        continue;
      if (v[0].starts_with("TCP"))
        s.set_tcp_conn_count(s.tcp_conn_count() + num(v[2]));
      if (v[0].starts_with("UDP"))
        s.set_udp_conn_count(s.udp_conn_count() + num(v[2]));
    }
  }
  devices(a, details);
  sensors(a);
  return a;
}
Rows processes() {
  struct ProcPrevCounters {
    uint64_t cpu = 0, read = 0, write = 0;
    bool hasRead = false, hasWrite = false;
  };
  static thread_local unordered_map<ProcId, ProcPrevCounters, ProcIdHash> prevCounters;
  static thread_local unordered_map<ProcId, ProcStaticCache, ProcIdHash> staticCache;
  static thread_local Clock::time_point lastTime{};
  auto now = Clock::now();
  double elapsed = lastTime == Clock::time_point{} ? 0.0 : chrono::duration<double>(now - lastTime).count();
  lastTime = now;
  unordered_map<ProcId, ProcPrevCounters, ProcIdHash> nextCounters;
  unordered_map<ProcId, ProcStaticCache, ProcIdHash> nextStatic;
  nextCounters.reserve(prevCounters.size() + 32);
  nextStatic.reserve(staticCache.size() + 32);

  Rows rows;
  static const long hz = sysconf(_SC_CLK_TCK);
  static const unsigned ncpu = max(1u, thread::hardware_concurrency());
  const double cpuScale = (hz > 0) ? (100.0 / double(hz) / double(ncpu)) : 0.0;
  auto boot = epoch() - num(line("/proc/uptime"));

  DIR *dir = opendir("/proc");
  if (!dir) {
    prevCounters.clear();
    staticCache.clear();
    return rows;
  }
  while (auto *ent = readdir(dir)) {
    const char *pidStr = ent->d_name;
    if (pidStr[0] < '1' || pidStr[0] > '9' || !numericCstr(pidStr)) continue;
    uint64_t pidNum = strtoull(pidStr, nullptr, 10);
    char pathBuf[64];
    snprintf(pathBuf, sizeof pathBuf, "/proc/%s/stat", pidStr);
    char statBuf[1024];
    ssize_t n = readSmallBuf(pathBuf, statBuf, sizeof statBuf);
    if (n <= 0) continue;
    const char *lp = static_cast<const char *>(memchr(statBuf, '(', size_t(n)));
    const char *rp = lp ? rfindChar(statBuf, size_t(n), ')') : nullptr;
    if (!lp || !rp || rp <= lp) continue;
    Process p;
    p.pidNum = pidNum;
    p.name.assign(lp + 1, size_t(rp - lp - 1));
    const char *cur = rp + 1;
    const char *end = statBuf + n;
    const char *ts = nullptr, *te = nullptr;
    uint64_t utime = 0, stime = 0;
    int idx = 0;
    while (idx <= 21) {
      while (cur < end && (*cur == ' ' || *cur == '\t')) ++cur;
      if (cur >= end) break;
      ts = cur;
      while (cur < end && *cur != ' ' && *cur != '\t' && *cur != '\n') ++cur;
      te = cur;
      if (idx == 0) p.status.assign(ts, size_t(te - ts));
      else if (idx == 1) p.ppid = strtoull(ts, nullptr, 10);
      else if (idx == 11) utime = strtoull(ts, nullptr, 10);
      else if (idx == 12) stime = strtoull(ts, nullptr, 10);
      else if (idx == 17) p.threads = strtoull(ts, nullptr, 10);
      else if (idx == 19) {
        p.born = strtoull(ts, nullptr, 10);
        p.key.reserve(32);
        p.key.append(pidStr);
        p.key.push_back(':');
        p.key.append(ts, size_t(te - ts));
      } else if (idx == 21) {
        static const long pageSize = sysconf(_SC_PAGESIZE);
        p.rss = strtoull(ts, nullptr, 10) * uint64_t(pageSize > 0 ? pageSize : 4096);
      }
      ++idx;
    }
    if (idx < 22 || p.key.empty()) continue;
    p.time = utime + stime;

    ProcId id{pidNum, p.born};
    ProcStaticCache sc;
    auto sit = staticCache.find(id);
    if (sit != staticCache.end()) sc = sit->second;
    if (sc.exe.empty()) {
      snprintf(pathBuf, sizeof pathBuf, "/proc/%s/exe", pidStr);
      char linkBuf[4096];
      ssize_t ln = ::readlink(pathBuf, linkBuf, sizeof linkBuf);
      if (ln > 0 && size_t(ln) < sizeof linkBuf) sc.exe.assign(linkBuf, size_t(ln));
    }
    if (sc.uid == uid_t(-1)) {
      snprintf(pathBuf, sizeof pathBuf, "/proc/%s", pidStr);
      struct stat st{};
      if (!::stat(pathBuf, &st)) sc.uid = st.st_uid;
    }
    if (sc.user.empty() && sc.uid != uid_t(-1)) {
      sc.user = lookupUserCached(sc.uid);
    }
    p.path = sc.exe;
    p.uid = sc.uid;

    auto &r = add(rows, p.key, p.name);
    auto &l = labels(r);
    auto &m = metrics(r);
    l["status"] = p.status;
    l["path"] = p.path;
    if (!sc.user.empty()) l["user"] = sc.user;
    m["pid"] = double(pidNum);
    m["ppid"] = double(p.ppid);
    m["threads"] = double(p.threads);
    m["started"] = double(hz > 0 ? boot + p.born / uint64_t(hz) : boot);
    m["memory"] = double(p.rss);

    ProcPrevCounters curC;
    curC.cpu = p.time;
    readProcIo(pidStr, curC.read, curC.hasRead, curC.write, curC.hasWrite);
    auto pit = prevCounters.find(id);
    if (pit != prevCounters.end() && elapsed > 0.0) {
      if (curC.cpu >= pit->second.cpu && cpuScale > 0.0)
        m["cpu"] = min(100.0, double(curC.cpu - pit->second.cpu) * cpuScale / elapsed);
      if (curC.hasRead && pit->second.hasRead && curC.read >= pit->second.read)
        m["read"] = double(curC.read - pit->second.read) / elapsed;
      if (curC.hasWrite && pit->second.hasWrite && curC.write >= pit->second.write)
        m["write"] = double(curC.write - pit->second.write) / elapsed;
    }
    nextCounters.emplace(id, curC);
    if (!sc.exe.empty() || !sc.user.empty() || sc.uid != uid_t(-1))
      nextStatic.emplace(id, std::move(sc));

    snprintf(pathBuf, sizeof pathBuf, "/proc/%s/fd", pidStr);
    int fdCount = countEntriesFast(pathBuf);
    if (fdCount >= 0) m["handles"] = fdCount;
    if (permitted(p, int(pidNum))) r.add_allowed(TERMINATE);
  }
  closedir(dir);
  prevCounters = std::move(nextCounters);
  staticCache = std::move(nextStatic);
  return rows;
}
string terminate(const Row &r) {
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
  int pid = int(r.metrics().at("pid"));
  int fd = syscall(SYS_pidfd_open, pid, 0);
  if (fd < 0)
    return errno == ESRCH ? "missing" : "denied";
  struct Guard {
    int fd;
    ~Guard() { close(fd); }
  } guard{fd};
  auto p = inspect(to_string(pid));
  if (p.key != r.key() || p.path != r.labels().at("path"))
    return "changed";
  if (!permitted(p, pid))
    return "protected";
  if (syscall(SYS_pidfd_send_signal, fd, SIGTERM, nullptr, 0))
    return "denied";
  pollfd item{fd, POLLIN, 0};
  return poll(&item, 1, 2000) > 0 && (item.revents & POLLIN) ? "ok" : "unknown";
#else
  return "unsupported";
#endif
}
Rows connections() {
  unordered_map<uint64_t, std::pair<uint64_t, string>> owners;
  if (DIR *dir = opendir("/proc")) {
    while (auto *ent = readdir(dir)) {
      const char *pidStr = ent->d_name;
      if (pidStr[0] < '1' || pidStr[0] > '9' || !numericCstr(pidStr)) continue;
      char fdDirPath[64];
      snprintf(fdDirPath, sizeof fdDirPath, "/proc/%s/fd", pidStr);
      DIR *fdDir = opendir(fdDirPath);
      if (!fdDir) continue;
      uint64_t pidNum = strtoull(pidStr, nullptr, 10);
      string name;
      bool nameLoaded = false;
      while (auto *fdEnt = readdir(fdDir)) {
        if (fdEnt->d_name[0] == '.') continue;
        char linkPath[128], dest[128];
        snprintf(linkPath, sizeof linkPath, "/proc/%s/fd/%s", pidStr, fdEnt->d_name);
        ssize_t n = ::readlink(linkPath, dest, sizeof dest - 1);
        if (n > 9 && memcmp(dest, "socket:[", 8) == 0 && dest[n - 1] == ']') {
          dest[n - 1] = '\0';
          if (!nameLoaded) {
            char commPath[64];
            snprintf(commPath, sizeof commPath, "/proc/%s/comm", pidStr);
            name = line(commPath);
            nameLoaded = true;
          }
          uint64_t inode = strtoull(dest + 8, nullptr, 10);
          owners.emplace(inode, std::pair<uint64_t, string>{pidNum, name});
        }
      }
      closedir(fdDir);
    }
    closedir(dir);
  }
  Rows rows;
  static const char *states[] = {"",          "ESTABLISHED", "SYN_SENT",    "SYN_RECEIVED", "FIN_WAIT1",
                                 "FIN_WAIT2", "TIME_WAIT",   "CLOSED",      "CLOSE_WAIT",   "LAST_ACK",
                                 "LISTEN",    "CLOSING",     "SYN_RECEIVED"};
  for (bool ipv6 : {false, true})
    for (bool tcp : {true, false}) {
      string protocol = tcp ? "tcp" : "udp";
      ifstream in("/proc/net/" + protocol + (ipv6 ? "6" : ""));
      string l;
      getline(in, l);
      const size_t expectLen = ipv6 ? 37 : 13;
      while (getline(in, l)) {
        const char *cur = l.c_str();
        const char *end = cur + l.size();
        const char *tokS[10]{}, *tokE[10]{};
        int tc = 0;
        while (tc < 10) {
          while (cur < end && (*cur == ' ' || *cur == '\t')) ++cur;
          if (cur >= end) break;
          tokS[tc] = cur;
          while (cur < end && *cur != ' ' && *cur != '\t') ++cur;
          tokE[tc] = cur;
          ++tc;
        }
        if (tc < 10 || size_t(tokE[1] - tokS[1]) != expectLen || size_t(tokE[2] - tokS[2]) != expectLen)
          continue;
        string localEp(tokS[1], size_t(tokE[1] - tokS[1]));
        string remoteEp(tokS[2], size_t(tokE[2] - tokS[2]));
        string inodeStr(tokS[9], size_t(tokE[9] - tokS[9]));
        uint64_t inode = strtoull(tokS[9], nullptr, 10);
        uint64_t ownerPid = 0;
        string ownerName;
        auto oit = owners.find(inode);
        if (oit != owners.end()) {
          ownerPid = oit->second.first;
          ownerName = oit->second.second;
        }
        auto &r = add(rows, protocol + ":" + localEp + ":" + remoteEp + ":" + inodeStr, ownerName);
        auto &m = metrics(r);
        auto &tags = labels(r);
        if (ownerPid) m["pid"] = double(ownerPid);
        tags["protocol"] = tcp ? "TCP" : "UDP";
        tags["family"] = ipv6 ? "IPv6" : "IPv4";
        tags["local"] = ip(localEp, ipv6);
        m["port"] = double(strtoull(localEp.c_str() + localEp.size() - 4, nullptr, 16));
        auto remotePort = strtoull(remoteEp.c_str() + remoteEp.size() - 4, nullptr, 16);
        if (remotePort) {
          tags["remote"] = ip(remoteEp, ipv6);
          m["remotePort"] = double(remotePort);
        }
        auto state = strtoull(tokS[3], nullptr, 16);
        if (tcp && state < size(states)) tags["status"] = states[state];
      }
    }
  return rows;
}
} // namespace agent
