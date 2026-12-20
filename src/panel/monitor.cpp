#include "monitor.hpp"
#include "api.hpp"
#include "agent.hpp"
#include "bootstrap.hpp"
#include "sites/baota.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <ifaddrs.h>
#include <map>
#include <mutex>
#include <net/if.h>
#include <netinet/in.h>
#include <set>
#include <sstream>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <vector>

namespace panel {
namespace {

struct IfaceStat {
  std::string name;
  uint64_t rx = 0, tx = 0;
  double rxSpeed = 0, txSpeed = 0;
};

struct Snap {
  int64_t t = 0;
  double cpu = 0, memUsed = 0, memTotal = 0, memAvail = 0, memCached = 0, swapTotal = 0, swapUsed = 0;
  double load1 = 0, load5 = 0, load15 = 0;
  double netIn = 0, netOut = 0, ioRead = 0, ioWrite = 0;
  uint64_t rxTotal = 0, txTotal = 0, ioReadTotal = 0, ioWriteTotal = 0;
  uint64_t processes = 0;
  std::vector<IfaceStat> ifaces;
};

std::mutex g_mu;
Snap g_last;
std::deque<Snap> g_ring;
std::string g_processesJson = "[]";
std::atomic<int64_t> g_processesAt{0};

struct HostInfo {
  std::string hostname, os, kernel, arch, cpuModel;
  int cores = 1;
  uint64_t memTotal = 0;
};
HostInfo g_host;
std::once_flag g_hostOnce;

HostInfo detectHost() {
  HostInfo h;
  char buf[256];
  if (gethostname(buf, sizeof buf) == 0) h.hostname = buf;
  struct utsname u{};
  if (uname(&u) == 0) {
    h.kernel = std::string(u.release) + " " + u.version;
    h.arch = u.machine;
  }
  {
    std::ifstream in("/etc/os-release");
    std::string line;
    while (std::getline(in, line)) {
      if (line.rfind("PRETTY_NAME=", 0) == 0) {
        h.os = line.substr(12);
        if (h.os.size() >= 2 && h.os.front() == '"' && h.os.back() == '"') h.os = h.os.substr(1, h.os.size() - 2);
      }
    }
  }
  {
    std::ifstream in("/proc/cpuinfo");
    std::string line;
    while (std::getline(in, line)) {
      if (line.rfind("model name", 0) == 0) {
        auto c = line.find(':');
        if (c != std::string::npos) h.cpuModel = util::trim(line.substr(c + 1));
        break;
      }
    }
  }
  h.cores = int(std::max(1u, std::thread::hardware_concurrency()));
  if (h.cpuModel.empty()) h.cpuModel = "CPU";
  return h;
}

void readMem(Snap &s) {
  std::ifstream in("/proc/meminfo");
  std::string k;
  uint64_t v = 0;
  std::string unit;
  std::map<std::string, uint64_t> m;
  while (in >> k >> v) {
    std::getline(in, unit);
    if (!k.empty() && k.back() == ':') k.pop_back();
    m[k] = v * 1024;
  }
  s.memTotal = double(m["MemTotal"]);
  double avail = double(m.count("MemAvailable") ? m["MemAvailable"] : m["MemFree"] + m["Buffers"] + m["Cached"]);
  s.memAvail = avail;
  s.memUsed = s.memTotal - avail;
  s.memCached = double(m["Cached"] + m["Buffers"]);
  s.swapTotal = double(m["SwapTotal"]);
  s.swapUsed = double(m["SwapTotal"] - m["SwapFree"]);
}

std::vector<IfaceStat> readNet(uint64_t &rxTotal, uint64_t &txTotal) {
  std::vector<IfaceStat> out;
  rxTotal = txTotal = 0;
  std::ifstream in("/proc/net/dev");
  std::string line;
  std::getline(in, line);
  std::getline(in, line);
  while (std::getline(in, line)) {
    auto c = line.find(':');
    if (c == std::string::npos) continue;
    std::string name = util::trim(line.substr(0, c));
    std::istringstream rest(line.substr(c + 1));
    uint64_t vals[16] = {0};
    for (int i = 0; i < 16 && (rest >> vals[i]); ++i) {}
    if (name == "lo") continue;
    IfaceStat st;
    st.name = name;
    st.rx = vals[0];
    st.tx = vals[8];
    rxTotal += st.rx;
    txTotal += st.tx;
    out.push_back(st);
  }
  return out;
}

uint64_t diskSectors(uint64_t &readBytes, uint64_t &writeBytes) {
  readBytes = writeBytes = 0;
  std::ifstream in("/proc/diskstats");
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream ss(line);
    int major, minor;
    std::string name;
    uint64_t v[14] = {0};
    ss >> major >> minor >> name;
    if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0) continue;
    // Only whole disks are listed under /sys/block; counting partitions as
    // well double-counts every byte of I/O.
    if (!util::isDir("/sys/block/" + name)) continue;
    for (int i = 0; i < 11 && (ss >> v[i]); ++i) {}
    readBytes += v[2] * 512;  // sectors read (field 3)
    writeBytes += v[6] * 512; // sectors written (field 7)
  }
  return 0;
}

double cpuUsage() {
  static std::mutex mu;
  static uint64_t prevTotal = 0, prevIdle = 0;
  std::ifstream in("/proc/stat");
  std::string cpu;
  uint64_t total = 0, idle = 0;
  if (in >> cpu) {
    uint64_t v = 0;
    for (int i = 0; i < 10 && (in >> v); ++i) {
      if (i == 3) idle += v;
      if (i == 4) idle += v;
      if (i < 8) total += v;
    }
  }
  std::lock_guard lock(mu);
  double usage = 0;
  if (prevTotal && total > prevTotal) {
    double dt = double(total - prevTotal);
    double di = double(idle > prevIdle ? idle - prevIdle : 0);
    usage = std::clamp(100.0 * (dt - di) / dt, 0.0, 100.0);
  }
  prevTotal = total;
  prevIdle = idle;
  return usage;
}

std::string processesToJson(const agent::Rows &rows) {
  Json arr = Json::array();
  for (const auto &[key, r] : rows) {
    const auto &m = r.metrics();
    const auto &l = r.labels();
    Json p = Json::object();
    p["pid"] = (int64_t)(m.count("pid") ? m.at("pid") : 0);
    p["ppid"] = (int64_t)(m.count("ppid") ? m.at("ppid") : 0);
    p["name"] = l.count("name") ? l.at("name") : r.key();
    p["user"] = l.count("user") ? l.at("user") : "";
    p["status"] = l.count("status") ? l.at("status") : "";
    p["path"] = l.count("path") ? l.at("path") : "";
    p["cpu"] = m.count("cpu") ? m.at("cpu") : 0.0;
    p["mem"] = m.count("memory") ? m.at("memory") : 0.0;
    p["threads"] = (int64_t)(m.count("threads") ? m.at("threads") : 0);
    p["handles"] = (int64_t)(m.count("handles") ? m.at("handles") : 0);
    p["started"] = (int64_t)(m.count("started") ? m.at("started") : 0);
    std::string cmd = util::readSmall("/proc/" + std::to_string(p["pid"].asInt()) + "/cmdline", 4096);
    for (auto &c : cmd)
      if (c == '\0') c = ' ';
    p["cmd"] = util::trim(cmd);
    arr.push(p);
  }
  return arr.dump();
}

void sampleOnce() {
  Snap s;
  s.t = util::nowSec();
  s.cpu = std::clamp(cpuUsage(), 0.0, 100.0);
  readMem(s);
  {
    std::ifstream in("/proc/loadavg");
    in >> s.load1 >> s.load5 >> s.load15;
  }
  uint64_t rx = 0, tx = 0, dr = 0, dw = 0;
  s.ifaces = readNet(rx, tx);
  diskSectors(dr, dw);
  s.rxTotal = rx;
  s.txTotal = tx;
  s.ioReadTotal = dr;
  s.ioWriteTotal = dw;
  {
    // Number of running process entries under /proc (numeric directories).
    std::error_code ec;
    uint64_t count = 0;
    for (auto it = std::filesystem::directory_iterator("/proc", ec);
         !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
      auto name = it->path().filename().string();
      if (!name.empty() && name.find_first_not_of("0123456789") == std::string::npos) ++count;
    }
    s.processes = count;
  }
  std::lock_guard lock(g_mu);
  if (g_last.t && s.t >= g_last.t) {
    double dt = double(std::max<int64_t>(1, s.t - g_last.t));
    s.netIn = rx >= g_last.rxTotal ? double(rx - g_last.rxTotal) / dt : 0;
    s.netOut = tx >= g_last.txTotal ? double(tx - g_last.txTotal) / dt : 0;
    s.ioRead = dr >= g_last.ioReadTotal ? double(dr - g_last.ioReadTotal) / dt : 0;
    s.ioWrite = dw >= g_last.ioWriteTotal ? double(dw - g_last.ioWriteTotal) / dt : 0;
    for (auto &it : s.ifaces) {
      for (auto &old : g_last.ifaces) {
        if (old.name == it.name) {
          it.rxSpeed = it.rx >= old.rx ? double(it.rx - old.rx) / dt : 0;
          it.txSpeed = it.tx >= old.tx ? double(it.tx - old.tx) / dt : 0;
        }
      }
    }
  }
  g_last = s;
  g_ring.push_back(s);
  while (g_ring.size() > 3600) g_ring.pop_front();
}

bool isVirtualIface(const std::string &name) {
  static constexpr const char *kPrefixes[] = {
      "docker", "br-", "veth", "cni", "flannel", "cali", "kube", "virbr", "podman",
      "lxc",    "lxd", "tailscale", "wg", "tun", "tap", "utun", "zt", "dummy",
  };
  for (const char *prefix : kPrefixes) {
    if (name.rfind(prefix, 0) == 0) return true;
  }
  return false;
}

std::vector<std::string> localAddresses() {
  std::vector<NetAddrCandidate> candidates;
  struct ifaddrs *ifa = nullptr;
  if (getifaddrs(&ifa) != 0) return {};
  for (auto *p = ifa; p; p = p->ifa_next) {
    if (!p->ifa_addr) continue;
    NetAddrCandidate c;
    c.iface = p->ifa_name ? p->ifa_name : "";
    c.isLoopback = (p->ifa_flags & IFF_LOOPBACK) != 0;
    c.isUp = (p->ifa_flags & IFF_UP) != 0;
    char buf[INET6_ADDRSTRLEN] = {0};
    if (p->ifa_addr->sa_family == AF_INET) {
      c.isIpv6 = false;
      if (!inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(p->ifa_addr)->sin_addr, buf, sizeof buf)) continue;
    } else if (p->ifa_addr->sa_family == AF_INET6) {
      c.isIpv6 = true;
      if (!inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6 *>(p->ifa_addr)->sin6_addr, buf, sizeof buf)) continue;
    } else {
      continue;
    }
    c.ip = buf;
    candidates.push_back(std::move(c));
  }
  freeifaddrs(ifa);
  return filterAndSortLocalAddresses(candidates);
}

Json disksJson() {
  Json arr = Json::array();
  std::ifstream in("/proc/mounts");
  std::string dev, mount, fstype, rest;
  std::map<std::string, bool> seen;
  while (in >> dev >> mount >> fstype) {
    std::getline(in, rest);
    if (dev.rfind("/dev/", 0) != 0 && mount != "/") continue;
    if (fstype == "squashfs" || fstype == "iso9660" || fstype == "tmpfs" || fstype == "devtmpfs") continue;
    if (seen[mount]) continue;
    seen[mount] = true;
    struct statvfs st{};
    if (statvfs(mount.c_str(), &st) != 0 || st.f_blocks == 0) continue;
    uint64_t total = uint64_t(st.f_blocks) * st.f_frsize;
    uint64_t avail = uint64_t(st.f_bavail) * st.f_frsize;
    uint64_t used = total - uint64_t(st.f_bfree) * st.f_frsize;
    Json d = Json::object();
    d["mount"] = mount;
    d["fs"] = fstype;
    d["device"] = dev;
    d["total"] = total;
    d["used"] = used;
    d["avail"] = avail;
    d["percent"] = total ? double(used) * 100.0 / double(total) : 0.0;
    arr.push(d);
  }
  return arr;
}

Json siteCounts() {
  std::set<std::string> managedNames;
  int total = 0, enabled = 0;
  try {
    for (auto &row : db().query("SELECT name,enabled FROM sites")) {
      managedNames.insert(util::lower(row.get("name")));
      ++total;
      if (row.getInt("enabled") == 1) ++enabled;
    }
  } catch (...) {
  }
  for (const auto &site : sites::baotaSites(managedNames)) {
    ++total;
    if (site.enabled) ++enabled;
  }
  Json counts = Json::object();
  counts["sites"] = total;
  counts["sites_enabled"] = enabled;
  return counts;
}

} // namespace

std::vector<std::string> filterAndSortLocalAddresses(const std::vector<NetAddrCandidate> &candidates) {
  struct RankedAddr {
    int ifaceRank = 0;
    int familyRank = 0;
    size_t index = 0;
    std::string ip;
  };
  std::vector<RankedAddr> ranked;
  ranked.reserve(candidates.size());
  for (size_t i = 0; i < candidates.size(); ++i) {
    const auto &c = candidates[i];
    if (c.ip.empty() || c.isLoopback || !c.isUp || c.iface == "lo") continue;
    if (!c.isIpv6) {
      struct in_addr in4{};
      if (inet_pton(AF_INET, c.ip.c_str(), &in4) != 1) continue;
      uint32_t addr = ntohl(in4.s_addr);
      if ((addr & 0xff000000u) == 0x7f000000u) continue;
      if ((addr & 0xff000000u) == 0x00000000u) continue;
      if ((addr & 0xffff0000u) == 0xa9fe0000u) continue;
    } else {
      struct in6_addr in6{};
      if (inet_pton(AF_INET6, c.ip.c_str(), &in6) != 1) continue;
      if (IN6_IS_ADDR_LOOPBACK(&in6) || IN6_IS_ADDR_LINKLOCAL(&in6) || IN6_IS_ADDR_UNSPECIFIED(&in6) ||
          IN6_IS_ADDR_MULTICAST(&in6)) {
        continue;
      }
    }
    ranked.push_back({isVirtualIface(c.iface) ? 1 : 0, c.isIpv6 ? 1 : 0, i, c.ip});
  }
  std::sort(ranked.begin(), ranked.end(), [](const RankedAddr &a, const RankedAddr &b) {
    return std::tie(a.ifaceRank, a.familyRank, a.index) < std::tie(b.ifaceRank, b.familyRank, b.index);
  });
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const auto &r : ranked) {
    if (seen.insert(r.ip).second) out.push_back(r.ip);
  }
  return out;
}

void startMonitorThread() {
  std::call_once(g_hostOnce, [] { g_host = detectHost(); });
  sampleOnce();
  std::thread([] {
    int tick = 0;
    while (true) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      try {
        sampleOnce();
      } catch (...) {
      }
      ++tick;
      if (tick % 2 == 0) {
        try {
          auto rows = agent::processes();
          std::string js = processesToJson(rows);
          std::lock_guard lock(g_mu);
          g_processesJson = std::move(js);
          g_processesAt = util::nowSec();
        } catch (...) {
        }
      }
      if (tick % 15 == 0) {
        try {
          Snap s;
          {
            std::lock_guard lock(g_mu);
            s = g_last;
          }
          db().insert("INSERT OR REPLACE INTO monitor(t,cpu,mem,net_in,net_out,load,io_read,io_write) VALUES(?,?,?,?,?,?,?,?)",
                      {std::to_string(s.t), std::to_string(s.cpu), std::to_string(s.memUsed), std::to_string(s.netIn),
                       std::to_string(s.netOut), std::to_string(s.load1), std::to_string(s.ioRead), std::to_string(s.ioWrite)});
        } catch (...) {
        }
      }
      if (tick % 600 == 0) {
        try {
          db().exec("DELETE FROM monitor WHERE t < " + std::to_string(util::nowSec() - 7 * 86400));
        } catch (...) {
        }
      }
    }
  }).detach();
}

Json overviewJson() {
  std::call_once(g_hostOnce, [] { g_host = detectHost(); });
  Snap s;
  std::vector<Snap> recent;
  {
    std::lock_guard lock(g_mu);
    s = g_last;
    recent.assign(g_ring.begin(), g_ring.end());
  }
  Json j = Json::object();
  j["time"] = util::nowSec();
  Json host = Json::object();
  host["hostname"] = g_host.hostname;
  host["os"] = g_host.os;
  host["kernel"] = g_host.kernel;
  host["arch"] = g_host.arch;
  host["cpu_model"] = g_host.cpuModel;
  host["cores"] = g_host.cores;
  double uptime = 0;
  {
    std::ifstream in("/proc/uptime");
    in >> uptime;
  }
  host["uptime"] = uptime;
  host["boot_time"] = util::nowSec() - int64_t(uptime);
  Json ips = Json::array();
  for (auto &ip : localAddresses()) ips.push(ip);
  host["ips"] = ips;
  const std::string pub = publicIp(false);
  if (!pub.empty()) host["public_ip"] = pub;
  j["host"] = host;

  Json cpu = Json::object();
  cpu["usage"] = s.cpu;
  cpu["cores"] = g_host.cores;
  cpu["model"] = g_host.cpuModel;
  cpu["load"] = Json::array({s.load1, s.load5, s.load15});
  cpu["processes"] = s.processes;
  j["cpu"] = cpu;

  Json mem = Json::object();
  mem["total"] = s.memTotal;
  mem["used"] = s.memUsed;
  mem["available"] = s.memAvail;
  mem["cached"] = s.memCached;
  mem["percent"] = s.memTotal > 0 ? s.memUsed * 100.0 / s.memTotal : 0;
  mem["swap_total"] = s.swapTotal;
  mem["swap_used"] = s.swapUsed;
  j["mem"] = mem;

  j["disks"] = disksJson();

  Json net = Json::object();
  net["up"] = s.netOut;
  net["down"] = s.netIn;
  net["total_up"] = s.txTotal;
  net["total_down"] = s.rxTotal;
  Json ifs = Json::array();
  for (auto &it : s.ifaces) {
    Json i = Json::object();
    i["name"] = it.name;
    i["rx"] = it.rx;
    i["tx"] = it.tx;
    i["rx_speed"] = it.rxSpeed;
    i["tx_speed"] = it.txSpeed;
    ifs.push(i);
  }
  net["interfaces"] = ifs;
  j["net"] = net;

  Json io = Json::object();
  io["read"] = s.ioRead;
  io["write"] = s.ioWrite;
  io["read_total"] = s.ioReadTotal;
  io["write_total"] = s.ioWriteTotal;
  j["io"] = io;

  j["counts"] = siteCounts();

  Json chart = Json::object();
  Json cc = Json::array(), mm = Json::array(), ni = Json::array(), no = Json::array(), tt = Json::array();
  size_t start = recent.size() > 60 ? recent.size() - 60 : 0;
  for (size_t i = start; i < recent.size(); ++i) {
    cc.push(recent[i].cpu);
    mm.push(recent[i].memTotal > 0 ? recent[i].memUsed * 100.0 / recent[i].memTotal : 0);
    ni.push(recent[i].netIn);
    no.push(recent[i].netOut);
    tt.push(recent[i].t);
  }
  chart["cpu"] = cc;
  chart["mem"] = mm;
  chart["net_in"] = ni;
  chart["net_out"] = no;
  chart["t"] = tt;
  j["chart"] = chart;
  return j;
}

Json historyJson(int minutes) {
  minutes = std::clamp(minutes, 1, 7 * 24 * 60);
  int64_t since = util::nowSec() - int64_t(minutes) * 60;
  Json arr = Json::array();
  auto rows = db().query("SELECT t,cpu,mem,net_in,net_out,load,io_read,io_write FROM monitor WHERE t>=? ORDER BY t", {std::to_string(since)});
  for (auto &r : rows) {
    Json o = Json::object();
    o["t"] = r.getInt("t");
    o["cpu"] = r.getDouble("cpu");
    o["mem"] = r.getDouble("mem");
    o["net_in"] = r.getDouble("net_in");
    o["net_out"] = r.getDouble("net_out");
    o["load"] = r.getDouble("load");
    o["io_read"] = r.getDouble("io_read");
    o["io_write"] = r.getDouble("io_write");
    arr.push(o);
  }
  return arr;
}

Json netDetailJson() {
  Snap s;
  {
    std::lock_guard lock(g_mu);
    s = g_last;
  }
  Json j = Json::object();
  j["up"] = s.netOut;
  j["down"] = s.netIn;
  j["total_up"] = s.txTotal;
  j["total_down"] = s.rxTotal;
  Json ifs = Json::array();
  for (auto &it : s.ifaces) {
    Json i = Json::object();
    i["name"] = it.name;
    i["rx"] = it.rx;
    i["tx"] = it.tx;
    i["rx_speed"] = it.rxSpeed;
    i["tx_speed"] = it.txSpeed;
    ifs.push(i);
  }
  j["interfaces"] = ifs;
  return j;
}

Json processListJson() {
  std::lock_guard lock(g_mu);
  return Json::parseOr(g_processesJson, Json::array());
}

Json killProcessJson(int pid, int sig) {
  if (pid <= 1) fail("不允许结束该进程");
  if (pid == getpid()) fail("不允许结束面板进程");
  if (sig != SIGTERM && sig != SIGKILL) fail("不支持的信号");
  if (::kill(pid_t(pid), sig) != 0) fail(std::string("操作失败：") + strerror(errno));
  Json j = Json::object();
  j["pid"] = pid;
  j["signal"] = sig;
  return j;
}

} // namespace panel
