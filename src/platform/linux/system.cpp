#include "agent.hpp"
#include <arpa/inet.h>
#include <cstdlib>
#include <dirent.h>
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
namespace agent {
using namespace std;
namespace {
string line(const string &path) {
  ifstream f(path);
  string s;
  getline(f, s);
  return s;
}
string linkTarget(const string &path) {
  char b[4096];
  auto n = readlink(path.c_str(), b, sizeof b);
  return n > 0 && size_t(n) < sizeof b ? string(b, n) : string{};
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
  uint64_t born = 0, ppid = 0, threads = 0, time = 0, rss = 0;
  uid_t uid = uid_t(-1);
};
Process inspect(const string &pid) {
  Process p;
  auto path = "/proc/" + pid;
  auto statline = line(path + "/stat");
  auto i = statline.find('('), j = statline.rfind(')');
  if (i == string::npos || j == string::npos || j <= i)
    return {};
  auto v = split(statline.substr(j + 1));
  if (v.size() < 22)
    return {};
  p.name = statline.substr(i + 1, j - i - 1);
  p.born = num(v[19]);
  p.key = pid + ":" + v[19];
  p.status = v[0];
  p.time = num(v[11]) + num(v[12]);
  p.ppid = num(v[1]);
  p.threads = num(v[17]);
  p.rss = num(v[21]) * sysconf(_SC_PAGESIZE);
  p.path = linkTarget(path + "/exe");
  struct stat st{};
  if (!stat(path.c_str(), &st))
    p.uid = st.st_uid;
  return p;
}
bool permitted(const Process &p, int pid) {
  return config.management && pid > 1 && pid != getpid() && p.uid >= 1000 && p.uid != uid_t(-1) &&
         p.uid != 65534 && p.born && p.status != "Z" && p.path.starts_with('/') &&
         !p.path.ends_with(" (deleted)") && config.processes.contains(p.path) &&
         !p.path.ends_with("/wushang-agent");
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
  each("/proc", [&](const string &n) {
    if (numeric(n))
      s.set_process_count(s.process_count() + 1);
  });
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
  static thread_local Rate delta;
  delta.begin();
  Rows rows;
  const auto hz = sysconf(_SC_CLK_TCK);
  auto boot = epoch() - num(line("/proc/uptime"));
  each("/proc", [&](const string &pid) {
    if (!numeric(pid))
      return;
    auto p = inspect(pid);
    if (p.key.empty())
      return;
    auto &r = add(rows, p.key, p.name);
    auto &l = labels(r);
    auto &m = metrics(r);
    l["status"] = p.status;
    l["path"] = p.path;
    if (p.uid != uid_t(-1)) {
      passwd record{}, *pw = nullptr;
      char buf[4096];
      getpwuid_r(p.uid, &record, buf, sizeof(buf), &pw);
      l["user"] = pw ? pw->pw_name : to_string(p.uid);
    }
    m["pid"] = num(pid);
    m["ppid"] = p.ppid;
    m["threads"] = p.threads;
    m["started"] = boot + p.born / hz;
    m["memory"] = p.rss;
    if (delta.rate(r, "cpu", p.time, 100. / hz / max(1u, thread::hardware_concurrency())))
      m["cpu"] = min(100., m["cpu"]);
    auto path = "/proc/" + pid;
    auto io = counters(path + "/io");
    if (io.contains("read_bytes"))
      delta.rate(r, "read", io["read_bytes"]);
    if (io.contains("write_bytes"))
      delta.rate(r, "write", io["write_bytes"]);
    int count = 0;
    if (each(path + "/fd", [&](const auto &) { count++; }))
      m["handles"] = count;
    if (permitted(p, num(pid)))
      r.add_allowed(TERMINATE);
  });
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
  map<string, std::pair<string, string>> owners;
  each("/proc", [&](const string &pid) {
    if (!numeric(pid))
      return;
    auto root = "/proc/" + pid + "/";
    auto name = line(root + "comm");
    each(root + "fd", [&](const string &fd) {
      auto dest = linkTarget(root + "fd/" + fd);
      if (dest.starts_with("socket:[") && dest.ends_with(']'))
        owners[dest.substr(8, dest.size() - 9)] = {pid, name};
    });
  });
  Rows rows;
  for (bool ipv6 : {false, true})
    for (bool tcp : {true, false}) {
      string protocol = tcp ? "tcp" : "udp";
      ifstream in("/proc/net/" + protocol + (ipv6 ? "6" : ""));
      string l;
      getline(in, l);
      while (getline(in, l)) {
        auto v = split(l);
        if (v.size() < 10 || v[1].size() != (ipv6 ? 37 : 13) || v[2].size() != v[1].size())
          continue;
        auto [pid, name] = owners[v[9]];
        auto &r = add(rows, protocol + ":" + v[1] + ":" + v[2] + ":" + v[9], name);
        auto &m = metrics(r);
        auto &tags = labels(r);
        if (!pid.empty())
          m["pid"] = num(pid);
        tags["protocol"] = tcp ? "TCP" : "UDP";
        tags["family"] = ipv6 ? "IPv6" : "IPv4";
        tags["local"] = ip(v[1], ipv6);
        m["port"] = num(v[1].substr(v[1].size() - 4), 16);
        auto remotePort = num(v[2].substr(v[2].size() - 4), 16);
        if (remotePort) {
          tags["remote"] = ip(v[2], ipv6);
          m["remotePort"] = remotePort;
        }
        static const char *states[] = {"",          "ESTABLISHED", "SYN_SENT",    "SYN_RECEIVED", "FIN_WAIT1",
                                       "FIN_WAIT2", "TIME_WAIT",   "CLOSED",      "CLOSE_WAIT",   "LAST_ACK",
                                       "LISTEN",    "CLOSING",     "SYN_RECEIVED"};
        auto state = num(v[3], 16);
        if (tcp && state < size(states))
          tags["status"] = states[state];
      }
    }
  return rows;
}
} // namespace agent
